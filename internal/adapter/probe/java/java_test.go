package java

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// hostSpelling is the twin of the one in probe/binaries_test.go, where the
// comment explains why all four of these test packages need it.
func hostSpelling(path string) string {
	return strings.ReplaceAll(path, `\`, string(filepath.Separator))
}

// The Windows tree these fixtures describe, spelled for the host. Only the
// separator follows the platform - the shape stays Windows, because that is the
// machine being described.
var (
	jdk25      = hostSpelling(`C:\jdk-25`)
	jdk25Store = hostSpelling(`C:\jdk-25\lib\security\cacerts`)
	jdk25Tool  = hostSpelling(`C:\jdk-25\bin\keytool.exe`)
	jdk25Javac = hostSpelling(`C:\jdk-25\bin\javac.exe`)
	jre8       = hostSpelling(`C:\jre8`)
	jre8Store  = hostSpelling(`C:\jre8\lib\security\cacerts`)
	jre8Tool   = hostSpelling(`C:\jre8\bin\keytool.exe`)
)

func sourceOf(paths ...string) func(string) (io.ReadCloser, error) {
	key := func(path string) string { return filepath.Clean(path) }

	present := map[string]bool{}
	for _, path := range paths {
		present[key(path)] = true
	}
	return func(path string) (io.ReadCloser, error) {
		if !present[key(path)] {
			return nil, errors.New("no such file")
		}
		return io.NopCloser(strings.NewReader("x")), nil
	}
}

// A DIRECTORY IS NOT AN INSTALLATION - ADR48 part 2. Measured on this machine:
// two directories named latest, in both bitnesses, with no store inside.
func TestADirectoryWithoutAStoreIsNotAnInstall(t *testing.T) {
	source := sourceOf(
		jdk25Store, jdk25Tool, jdk25Javac,
		// THE latest DIRECTORY IS GIVEN A keytool ON PURPOSE. Without one it would be
		// rejected by the SECOND gate - no tool to read a store with - and the missing
		// store would never be the reason. The mutation register caught exactly that:
		// a fixture where two gates can both refuse proves neither of them.
		hostSpelling(`C:\Program Files\Java\latest\bin\keytool.exe`),
	)
	found := find(source, noLinks, []string{jdk25, hostSpelling(`C:\Program Files\Java\latest`)})
	if len(found) != 1 {
		t.Fatalf("found %d installs, want 1 - latest has no store", len(found))
	}
	if found[0].Variant != "jdk" {
		t.Errorf("variant %q, want jdk - javac is present", found[0].Variant)
	}
}

// THE VARIANT COMES FROM STRUCTURE, NOT FROM THE NAME. javac is in a JDK and not
// in a JRE - measured on both - so the row says which it is without reading a
// directory name, which is inviolable rule 19 turned on our own filesystem.
func TestAStoreWithoutJavacIsAJRE(t *testing.T) {
	source := sourceOf(jre8Store, jre8Tool)
	found := find(source, noLinks, []string{jre8})
	if len(found) != 1 || found[0].Variant != "jre" {
		t.Fatalf("got %+v, want one jre", found)
	}
}

// An installation whose keytool is missing cannot be read at all, so it is not
// an install this probe can speak for.
func TestAStoreWithNoKeytoolIsNotAnInstall(t *testing.T) {
	source := sourceOf(hostSpelling(`C:\broken\lib\security\cacerts`))
	if found := find(source, noLinks, []string{hostSpelling(`C:\broken`)}); len(found) != 0 {
		t.Errorf("found %+v, want none - there is no keytool to read the store with", found)
	}
}

// THE MACHINE IS keytool'S OWN HEADER, NOT THE PATH - ADR114 B15. The path rule
// named every install outside "(x86)" x64, an ARM Mac's included, so the second
// install here has "(x86)" in no part of its path and still says x86, and a
// keytool with no header the probe can read says nothing.
func TestTheBitnessComesFromTheKeytoolHeader(t *testing.T) {
	x86Tool := hostSpelling(`C:\Program Files (x86)\Java\jre8\bin\keytool.exe`)
	oddTool := hostSpelling(`C:\java\old\bin\keytool.exe`)
	plainTool := hostSpelling(`C:\java\plain\bin\keytool.exe`)
	source := withContent(sourceOf(
		hostSpelling(`C:\Program Files (x86)\Java\jre8\lib\security\cacerts`), x86Tool,
		hostSpelling(`C:\java\old\lib\security\cacerts`), oddTool,
		hostSpelling(`C:\java\plain\lib\security\cacerts`), plainTool,
	), map[string]string{x86Tool: i386Image, oddTool: i386Image})

	found := find(source, noLinks, []string{
		hostSpelling(`C:\Program Files (x86)\Java\jre8`), hostSpelling(`C:\java\old`), hostSpelling(`C:\java\plain`),
	})
	if len(found) != 3 {
		t.Fatalf("got %+v, want three installs", found)
	}
	for i, want := range []string{"x86", "x86", ""} {
		if found[i].Architecture != want {
			t.Errorf("%s: architecture %q, want %q", found[i].Root, found[i].Architecture, want)
		}
	}
}

// i386Image is the start of a 32-bit x86 PE image: the offset at 0x3c, then the
// signature and IMAGE_FILE_MACHINE_I386 where it points.
const i386Image = "MZ" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x40\x00\x00\x00" + "PE\x00\x00" + "\x4c\x01"

// withContent serves the given bodies for their paths and everything else as
// source does.
func withContent(source func(string) (io.ReadCloser, error), bodies map[string]string) func(string) (io.ReadCloser, error) {
	return func(path string) (io.ReadCloser, error) {
		if body, ok := bodies[path]; ok {
			return io.NopCloser(strings.NewReader(body)), nil
		}
		return source(path)
	}
}

// A NON-ZERO EXIT IS RECOGNISED BY ITS CODE AND NEVER BY ITS MESSAGE - inviolable
// rule 19. A wrong store password, a locked file and a corrupt store all arrive
// this way, and which one it was is somebody else's sentence in a language we do
// not choose.
func TestAKeytoolThatRefusesIsUnknownWithAReason(t *testing.T) {
	install := Install{Root: `C:\jdk`, Store: `C:\jdk\store`, Keytool: `C:\jdk\keytool.exe`}
	run := func(context.Context, string, ...string) (probe.Output, error) {
		return probe.Output{ExitCode: 1, Stderr: "keystore password was incorrect"}, nil
	}
	store := storeFor(context.Background(), run, install, [][]byte{{0x30}}, "", nil, atNoon())

	if store.TrustsPresentedChain != nil {
		t.Error("a store that would not open produced a verdict about trust")
	}
	if store.NotAssessed == "" {
		t.Error("a store that would not open gave no reason")
	}
	if strings.Contains(store.NotAssessed, "password was incorrect") {
		t.Errorf("the reason quotes the tool own message: %q", store.NotAssessed)
	}
	// IT HAS TO BE THE PROBE SAYING "I COULD NOT READ THIS", not the verifier
	// downstream saying "this store holds nothing". Both end without a verdict,
	// and a person sent to the wrong one looks at the wrong file - OBS56.
	if !strings.Contains(store.NotAssessed, "could not be read") {
		t.Errorf("the reason did not come from the probe that failed to read: %q", store.NotAssessed)
	}
}

// A LISTING CUT SHORT IS NO STORE - ADR114. What the runner kept parses as the
// first part of the store, so a root past the cut would read as missing.
func TestAListingCutShortIsUnknownRatherThanASmallerStore(t *testing.T) {
	install := Install{Root: `C:\jdk`, Store: `C:\jdk\store`, Keytool: `C:\jdk\keytool.exe`}
	run := func(context.Context, string, ...string) (probe.Output, error) {
		return probe.Output{Stdout: "-----BEGIN CERTIFICATE-----", Truncated: true}, nil
	}
	store := storeFor(context.Background(), run, install, [][]byte{{0x30}}, "", nil, atNoon())
	if store.TrustsPresentedChain != nil || !strings.Contains(store.NotAssessed, "not read in full") {
		t.Errorf("a listing cut short came back %v: %q", store.TrustsPresentedChain, store.NotAssessed)
	}
}

// JAVA_HOME NAMES ONE OF SIX ON THIS MACHINE - measured - so it may enrich a row
// and may never find one. An install nothing selects is perfectly real.
func TestSelectionNamesJavaHomeAndPathWithoutFindingAnything(t *testing.T) {
	// SPELLED FOR THE HOST because selectedBy matches PATH by SEGMENT, and a
	// segment needs a separator the platform recognises - left Windows-spelled
	// this whole tree is one element off Windows and the PATH half silently
	// stops being asked, which is how this passed here and failed on two other
	// platforms.
	root := hostSpelling(`C:\jdk-25`)
	install := Install{Root: root}

	by := selectedBy(install, root, []string{hostSpelling(`C:\jdk-25\bin`)})
	if len(by) != 2 || by[0] != "JAVA_HOME" || by[1] != "PATH" {
		t.Errorf("got %v, want both JAVA_HOME and PATH", by)
	}
	// The neighbouring-install trap, same as the git probe.
	if got := selectedBy(install, "", []string{hostSpelling(`C:\jdk-250\bin`)}); len(got) != 0 {
		t.Errorf("a neighbouring install claimed this one's place on PATH: %v", got)
	}
	if got := selectedBy(install, "", nil); got == nil || len(got) != 0 {
		t.Errorf("got %v, want an empty list that is not nil", got)
	}
}

// THE WHOLE PROBE, END TO END, because everything above tests a piece of it and
// a build could wire those pieces to nothing while every one of them stayed
// green. Measured shape: six installs on this machine, each its own row.
func TestTheProbeReturnsOneRowPerInstall(t *testing.T) {
	source := sourceOf(
		jdk25Store, jdk25Tool, jdk25Javac,
		jre8Store, jre8Tool,
	)
	run := func(context.Context, string, ...string) (probe.Output, error) {
		return probe.Output{ExitCode: 1}, nil
	}

	stores, err := Probe(source, noLinks, run, []string{jdk25, jre8, hostSpelling(`C:\nothing`)}, jdk25, nil, atNoon)(context.Background(), [][]byte{{0x30}})
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	if len(stores) != 2 {
		t.Fatalf("%d rows, want one per install", len(stores))
	}
	if stores[0].Variant != "jdk" || stores[1].Variant != "jre" {
		t.Errorf("variants %q and %q", stores[0].Variant, stores[1].Variant)
	}
	if len(stores[0].SelectedBy) == 0 {
		t.Error("JAVA_HOME named the first install and the row does not say so")
	}
}

// NO JAVA IS NOT AN ERROR - docs/20 rule 1. A machine without it sits outside
// the matrix, and "there is no Java here" is not a fact about trust.
func TestAMachineWithNoJavaIsNotAnError(t *testing.T) {
	stores, err := Probe(sourceOf(), noLinks, nil, []string{`C:\nothing`}, "", nil, atNoon)(context.Background(), nil)
	if err != nil {
		t.Errorf("a machine without Java produced an error: %v", err)
	}
	if len(stores) != 0 {
		t.Errorf("%d rows for a machine with no Java", len(stores))
	}
}

// A runner that cannot start the program at all is different from one that ran
// and refused: the first is our inability to ask, the second is an answer.
func TestARunnerThatCannotStartIsUnknownWithAReason(t *testing.T) {
	install := Install{Root: `C:\jdk`, Store: `C:\jdk\store`, Keytool: `C:\jdk\keytool.exe`}
	run := func(context.Context, string, ...string) (probe.Output, error) {
		return probe.Output{}, errors.New("executable file not found")
	}
	store := storeFor(context.Background(), run, install, [][]byte{{0x30}}, "", nil, atNoon())
	if store.NotAssessed == "" || store.TrustsPresentedChain != nil {
		t.Errorf("a probe that could not run still produced a verdict: %+v", store)
	}
}

// atNoon is the clock these tests hand to the verifier.
//
// A FIXED INSTANT RATHER THAN time.Now, because the question this clock decides
// is whether a certificate is out of date - and a test whose answer depends on
// the day it runs is a test that will one day fail for a reason nobody planted.
func atNoon() time.Time { return time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC) }

// noLinks is a resolver for a filesystem with no symbolic links on it.
func noLinks(path string) (string, error) { return path, nil }

// A JAVA ONLY PATH KNOWS ABOUT IS STILL AN INSTALLATION - OBS168. Measured
// 2026-10-19 in eclipse-temurin:21-jre: Java lives in /opt/java/openjdk, its bin
// is on PATH, nothing is under /usr/lib/jvm, and the matrix had no java row.
func TestAJavaOnlyPathKnowsAboutIsFound(t *testing.T) {
	root := hostSpelling(`\opt\java\openjdk`)
	bin := filepath.Join(root, "bin")
	source := sourceOf(filepath.Join(bin, "java"), filepath.Join(bin, "keytool"),
		filepath.Join(root, "lib", "security", "cacerts"))

	found := installations(source, noLinks, nil, []string{bin})
	if len(found) != 1 || found[0].Root != root {
		t.Fatalf("found %+v, want the installation behind java on PATH at %s", found, root)
	}
}

// ONE INSTALLATION REACHED TWICE IS ONE ROW. On Debian /usr/bin/java is a link
// ending inside /usr/lib/jvm, which the directory scan has already named - and
// taking two directories up from the link itself would land on /usr.
func TestAJavaReachedByTheScanAndByPathIsOneRow(t *testing.T) {
	jvm := hostSpelling(`\usr\lib\jvm\java-21-openjdk-amd64`)
	usrBin := hostSpelling(`\usr\bin`)
	linked := filepath.Join(usrBin, "java")
	source := sourceOf(linked, filepath.Join(jvm, "bin", "java"), filepath.Join(jvm, "bin", "keytool"),
		filepath.Join(jvm, "lib", "security", "cacerts"))
	resolve := func(path string) (string, error) {
		if path == linked {
			return filepath.Join(jvm, "bin", "java"), nil
		}
		return path, nil
	}

	found := installations(source, resolve, []string{jvm}, []string{usrBin})
	if len(found) != 1 {
		t.Fatalf("found %d rows for one installation reached by the scan and by PATH: %+v", len(found), found)
	}
}

// A java ON PATH WITH NO STORE BEHIND IT IS NOT AN INSTALLATION. A launcher
// directory on PATH, like the one Oracle installs, is refused by the same gate
// as any other candidate - ADR48 part 2.
func TestAJavaOnPathWithNoStoreBehindItIsNotAnInstall(t *testing.T) {
	launcher := hostSpelling(`C:\Program Files\Common Files\Oracle\Java\javapath`)
	source := sourceOf(filepath.Join(launcher, "java.exe"))
	if found := installations(source, noLinks, nil, []string{launcher}); len(found) != 0 {
		t.Errorf("a launcher with no store behind it became %+v", found)
	}
}

// JAVA_HOME IS NEVER ASKED WHERE JAVA IS - ADR50 kept that ban when it let PATH
// be searched. An installation that only JAVA_HOME names stays out of the
// matrix, and the row of one found otherwise is merely annotated with it.
func TestJavaHomeAloneFindsNothing(t *testing.T) {
	source := sourceOf(jdk25Store, jdk25Tool)
	stores, err := Probe(source, noLinks, nil, nil, jdk25, nil, atNoon)(context.Background(), [][]byte{{0x30}})
	if err != nil || len(stores) != 0 {
		t.Errorf("JAVA_HOME alone produced %d rows (err %v) - it may enrich a row and never find one", len(stores), err)
	}
}

// A LISTING LEAVES NO FILE BEHIND - inviolable rule 14. Every Java makes a
// directory of its own in the temporary directory unless it is told not to, and
// the two switches have to stand before the command they are for.
func TestKeytoolIsToldToLeaveNothingBehind(t *testing.T) {
	var given []string
	run := func(_ context.Context, _ string, args ...string) (probe.Output, error) {
		given = args
		return probe.Output{}, nil
	}
	if _, err := anchorsOf(t.Context(), run, Install{Store: "store"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"-J-XX:-UsePerfData", "-J-Dcom.ibm.tools.attach.enable=no", "-list"}
	if len(given) < len(want) || !slices.Equal(given[:len(want)], want) {
		t.Errorf("keytool was started with %q, want it to begin with %q", given, want)
	}
}
