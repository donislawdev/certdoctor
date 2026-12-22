package systemstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The store of a distribution in WSL - ADR179 - on a machine made of maps, so
// every rule is checked on every platform the tests run on.

const debianFolder = "/usr/local/share/ca-certificates"

// fakeWSL is a machine with distributions, and remembers what it was asked.
type fakeWSL struct {
	registered []string
	running    []string
	// bundle and directories are what each distribution's two answers say.
	bundle, directories map[string]string
	// listing replaces the answer to --list, and fails the questions named in it.
	listing func() (probe.Output, error)
	answer  map[string]func() (probe.Output, error)

	mu    sync.Mutex
	asked []string
}

func newWSL(names ...string) *fakeWSL {
	return &fakeWSL{registered: names, running: names, bundle: map[string]string{}, directories: map[string]string{},
		answer: map[string]func() (probe.Output, error){}}
}

// utf16Of is how wsl.exe writes its own output.
func utf16Of(s string) string {
	var out strings.Builder
	for _, unit := range utf16.Encode([]rune(s)) {
		out.WriteByte(byte(unit))
		out.WriteByte(byte(unit >> 8))
	}
	return out.String()
}

func (w *fakeWSL) run(_ context.Context, args ...string) (probe.Output, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if slices.Equal(args, []string{"--list", "--running", "--quiet"}) {
		w.asked = append(w.asked, "list")
		if w.listing != nil {
			return w.listing()
		}
		return probe.Output{Stdout: utf16Of(strings.Join(w.running, "\r\n") + "\r\n")}, nil
	}
	if len(args) != 6 || args[0] != "-d" || !slices.Equal(args[2:5], []string{"--exec", "/bin/sh", "-c"}) {
		return probe.Output{}, fmt.Errorf("asked in a way no test expects: %q", args)
	}
	question, said := "bundle", w.bundle
	if args[5] == directoryScript {
		question, said = "directories", w.directories
	}
	w.asked = append(w.asked, question+" "+args[1])
	if answer, found := w.answer[question+" "+args[1]]; found {
		return answer()
	}
	return probe.Output{Stdout: said[args[1]]}, nil
}

// fileLine is one file in the form the scripts write.
func fileLine(path string, content []byte) string {
	return fmt.Sprintf("= %d %s\n%s\n", len(content), path, content)
}

// rowsOf asks the probe once and checks every row against the contract.
func rowsOf(t *testing.T, w *fakeWSL, chain [][]byte) []report.TrustStore {
	t.Helper()
	ports := wslPorts{registered: func() ([]string, error) { return slices.Clone(w.registered), nil }, run: w.run}
	stores, err := wslProbe(ports, func() time.Time { return testClock })(context.Background(), chain)
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	for i := range stores {
		finding := report.Finding{Kind: report.FindingTrustStore, Summary: "a row", Source: report.SourceDetected, TrustStore: &stores[i]}
		if broken := finding.Breach(); broken != "" {
			t.Errorf("the contract refuses the row of %s: %s", stores[i].Instance, broken)
		}
		if stores[i].Runtime != report.RuntimeWSL {
			t.Errorf("the row of %s has the runtime %q", stores[i].Instance, stores[i].Runtime)
		}
	}
	return stores
}

// EACH DISTRIBUTION IS JUDGED BY ITS OWN BUNDLE. Two hold different authorities
// at the same path, and one answer for both would be wrong for one of them.
func TestEachRunningDistributionIsJudgedByItsOwnBundle(t *testing.T) {
	ours, other := anAuthority(t, "ours"), anAuthority(t, "other")
	leaf := aLeaf(t, ours, leafOptions{})
	w := newWSL("Ubuntu", "Debian")
	w.bundle["Ubuntu"] = fileLine(debianBundle, pemOf(ours.certificate, other.certificate)) + "k " + debianFolder + "\n"
	w.bundle["Debian"] = fileLine(debianBundle, pemOf(other.certificate)) + "k " + debianFolder + "\n"

	stores := rowsOf(t, w, [][]byte{leaf.Raw})
	if len(stores) != 2 || stores[0].Instance != "Debian" || stores[1].Instance != "Ubuntu" {
		t.Fatalf("got %d rows, want one for each distribution in the order of their names", len(stores))
	}
	debian, ubuntu := stores[0], stores[1]
	if !isRefused(debian, report.UnknownAuthority) || debian.StorePath != debianBundle || debian.SourceFolder != debianFolder {
		t.Errorf("Debian: refused=%v path %q folder %q (%q)", isRefused(debian, report.UnknownAuthority), debian.StorePath,
			debian.SourceFolder, debian.NotAssessed)
	}
	if debian.FileEnd != report.FileEndLineBreak {
		t.Error("Debian's bundle ends with a line break, and the row does not say so - its command would be withheld")
	}
	if !isTrusted(ubuntu) || ubuntu.TrustAnchorCount != 2 {
		t.Errorf("Ubuntu: trusted=%v with %d anchors, want trusted with 2", isTrusted(ubuntu), ubuntu.TrustAnchorCount)
	}
	if slices.Contains(w.asked, "directories Ubuntu") {
		t.Error("the directories of a distribution whose bundle trusts the chain were asked for")
	}
	if !slices.Contains(w.asked, "directories Debian") {
		t.Error("a refusal was reported without asking the directories beside the bundle")
	}
}

// A STOPPED DISTRIBUTION IS NOT STARTED - the owner's decision, and the reason
// the running ones are listed first. Any question to it would start it.
func TestAStoppedDistributionIsNeverAsked(t *testing.T) {
	ours := anAuthority(t, "ours")
	w := newWSL("Ubuntu", "archlinux")
	w.running = []string{"Ubuntu"}
	w.bundle["Ubuntu"] = fileLine(debianBundle, pemOf(ours.certificate))

	stores := rowsOf(t, w, [][]byte{aLeaf(t, ours, leafOptions{}).Raw})
	if len(stores) != 2 || !isTrusted(stores[0]) || !isUndetermined(stores[1], "not running") {
		t.Fatalf("got %+v, want Ubuntu judged and archlinux said to be stopped", stores)
	}
	for _, question := range w.asked {
		if strings.Contains(question, "archlinux") {
			t.Errorf("the stopped distribution was asked %q, which starts it", question)
		}
	}
}

// WITHOUT THE LIST NOBODY IS ASKED, whatever stopped it: a distribution that may
// be stopped is one a question may start. A sentence with a non-zero exit is the
// shape an older wsl.exe answers in, and it is never read.
func TestWithoutTheListOfRunningOnesNoneIsAsked(t *testing.T) {
	cases := map[string]func() (probe.Output, error){
		"it failed":            func() (probe.Output, error) { return probe.Output{}, errors.New("stopped before it answered") },
		"it ended with a code": func() (probe.Output, error) { return probe.Output{Stdout: utf16Of("Ubuntu\r\n"), ExitCode: 1}, nil },
	}
	for name, listing := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWSL("Ubuntu")
			w.listing = listing
			stores := rowsOf(t, w, [][]byte{aLeaf(t, anAuthority(t, "ours"), leafOptions{}).Raw})
			if len(stores) != 1 || !isUndetermined(stores[0], "could not say which distributions are running") {
				t.Fatalf("got %+v, want one row saying the list is missing", stores)
			}
			if !slices.Equal(w.asked, []string{"list"}) {
				t.Errorf("asked %q, want the list alone", w.asked)
			}
		})
	}
}

// NOTHING IS STARTED WHERE THERE IS NOTHING TO ASK: on a machine with no
// distribution, and on one with Docker Desktop's own alone.
func TestNothingIsStartedWithNoDistributionOfAPersons(t *testing.T) {
	for _, names := range [][]string{nil, {"docker-desktop", "docker-desktop-data"}} {
		w := newWSL(names...)
		if stores := rowsOf(t, w, nil); len(stores) != 0 || len(w.asked) != 0 {
			t.Errorf("%q: %d rows and %q asked, want nothing of either", names, len(stores), w.asked)
		}
	}
	w := newWSL("docker-desktop", "Ubuntu")
	if stores := rowsOf(t, w, nil); len(stores) != 1 || stores[0].Instance != "Ubuntu" {
		t.Errorf("beside Docker Desktop's: got %+v, want Ubuntu alone", stores)
	}
}

// A CERTIFICATE ONLY A DIRECTORY HOLDS leaves the answer to the program asking,
// as on Linux itself, and a directory nobody may read leaves the refusal unproven.
func TestTheDirectoriesOfADistributionAreWeighed(t *testing.T) {
	ours, other := anAuthority(t, "ours"), anAuthority(t, "other")
	bundle := fileLine(debianBundle, pemOf(other.certificate)) + "k " + debianFolder + "\n"
	cases := map[string]struct {
		answer func() (probe.Output, error)
		says   string
	}{
		"one closes it": {func() (probe.Output, error) {
			return probe.Output{Stdout: "d " + certsDir + "\n" + fileLine(certsDir, pemOf(ours.certificate))}, nil
		}, "does - programs that read that directory trust it"},
		"one cannot be read": {func() (probe.Output, error) {
			return probe.Output{Stdout: "! " + certsDir + "\n"}, nil
		}, "could not be read in full"},
		"one file cannot be read": {func() (probe.Output, error) {
			return probe.Output{Stdout: "d " + certsDir + "\n! " + certsDir + "/secret.pem\n"}, nil
		}, "could not be read in full"},
		"they hold more than is read": {func() (probe.Output, error) {
			return probe.Output{Stdout: "d " + certsDir + "\n", Truncated: true}, nil
		}, "holds more than this program reads"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWSL("Ubuntu")
			w.bundle["Ubuntu"] = bundle
			w.answer["directories Ubuntu"] = c.answer
			stores := rowsOf(t, w, [][]byte{aLeaf(t, ours, leafOptions{}).Raw})
			if len(stores) != 1 || !isUndetermined(stores[0], c.says) {
				t.Errorf("got %+v, want a row without a verdict saying %q", stores, c.says)
			}
		})
	}
}

// AN ANSWER THIS PROGRAM CANNOT STAND BEHIND IS NO VERDICT: a script that ended
// badly, an answer cut off, and one not in the form asked for. Each would
// otherwise be a store with certificates missing.
func TestAnAnswerThatIsNotWholeIsNotJudged(t *testing.T) {
	ours := anAuthority(t, "ours")
	whole := fileLine(debianBundle, pemOf(ours.certificate))
	cases := map[string]struct {
		out  probe.Output
		err  error
		says string
	}{
		"it could not be asked": {err: errors.New("wsl.exe is missing"), says: "wsl.exe is missing"},
		"it ended with a code":  {out: probe.Output{Stdout: whole, ExitCode: 127}, says: "ended with code 127"},
		"it was cut off":        {out: probe.Output{Stdout: whole, Truncated: true}, says: "more than this program reads"},
		"a line of its own":     {out: probe.Output{Stdout: "welcome to Ubuntu\n" + whole}, says: "not in the form"},
		"a length past the end": {out: probe.Output{Stdout: "= 99999 " + debianBundle + "\nshort\n"}, says: "not in the form"},
		"a length that is none": {out: probe.Output{Stdout: "= -1 " + debianBundle + "\nshort\n"}, says: "not in the form"},
		"no line break":         {out: probe.Output{Stdout: "k " + debianFolder}, says: "not in the form"},
		"a file with no name":   {out: probe.Output{Stdout: "= 5 \nshort\n"}, says: "not in the form"},
		"a bundle nobody reads": {out: probe.Output{Stdout: "! " + debianBundle + "\n"}, says: "could not be read"},
		"no bundle anywhere":    {out: probe.Output{Stdout: "k " + debianFolder + "\n"}, says: "there is no CA bundle"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWSL("Ubuntu")
			w.answer["bundle Ubuntu"] = func() (probe.Output, error) { return c.out, c.err }
			stores := rowsOf(t, w, [][]byte{aLeaf(t, ours, leafOptions{}).Raw})
			if len(stores) != 1 || !isUndetermined(stores[0], c.says) {
				t.Errorf("got %+v, want a row without a verdict saying %q", stores, c.says)
			}
		})
	}
}

// A FILE HOLDING LINES OF THE FORM STAYS ONE FILE, because its length is read
// before its bytes.
func TestAFileCannotSpeakForTheScript(t *testing.T) {
	inside := "k /tmp/elsewhere\n= 3 /etc/other\nabc\n"
	found, err := takeApart(fileLine(debianBundle, []byte(inside)) + "k " + debianFolder + "\n")
	if err != nil || found.files[debianBundle] != inside || len(found.files) != 1 || found.folder != debianFolder {
		t.Errorf("got %d files, folder %q, error %v - want the one file whole", len(found.files), found.folder, err)
	}
}

// THE SCRIPTS ASK FOR THE FILES THE LINUX PROBE READS, in its order. A list
// written again here could name another store than the distribution's own row.
func TestTheScriptsReadWhatTheLinuxProbeReads(t *testing.T) {
	for script, lists := range map[string][][]string{
		bundleScript:    {probe.LinuxBundles, sourceFolders},
		directoryScript: {probe.LinuxBundles, linuxLayout.directories.Paths},
	} {
		for _, list := range lists {
			if !strings.Contains(script, " in "+strings.Join(list, " ")+"; do") {
				t.Errorf("this script does not go through %q in that order:\n%s", list, script)
			}
		}
		if strings.Contains(script, "@") && strings.Contains(strings.ReplaceAll(script, `"$@"`, ""), "@") {
			t.Errorf("a list was never put into this script:\n%s", script)
		}
	}
}

// THE LIST OF NAMES IS READ AS wsl.exe WRITES IT, a byte order mark and an odd
// byte at the end included.
func TestTheNamesAreReadFromUTF16(t *testing.T) {
	for said, want := range map[string]string{
		utf16Of("Ubuntu\r\n"):       "Ubuntu\r\n",
		utf16Of("\ufeffUbuntu\r\n"): "Ubuntu\r\n",
		utf16Of("Ubuntu") + "x":     "Ubuntu",
		"":                          "",
	} {
		if got := fromUTF16(said); got != want {
			t.Errorf("%q read as %q, want %q", said, got, want)
		}
	}
}

// A NAME IS TAKEN ONLY FROM AN ENTRY WSL MARKED INSTALLED, and ends where the
// registry's NUL stands.
func TestOnlyAnInstalledDistributionHasAName(t *testing.T) {
	name := []byte("U\x00b\x00\x00\x00x\x00")
	for _, c := range []struct {
		state []byte
		want  string
	}{
		{[]byte{1, 0, 0, 0}, "Ub"},
		{[]byte{3, 0, 0, 0}, ""},
		{[]byte{1}, ""},
		{nil, ""},
	} {
		if got := nameWhenInstalled(c.state, name); got != c.want {
			t.Errorf("state %v: got %q, want %q", c.state, got, c.want)
		}
	}
}

// A LIST THE REGISTRY WOULD NOT GIVE is the probe's own failure, never a machine
// without WSL.
func TestAListThatCannotBeReadIsAFailure(t *testing.T) {
	ports := wslPorts{registered: func() ([]string, error) { return nil, errors.New("access is denied") }}
	stores, err := wslProbe(ports, time.Now)(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "access is denied") || len(stores) != 0 {
		t.Errorf("got %d rows and the error %v, want the failure said", len(stores), err)
	}
}
