package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// desk is a person at a terminal, with a home folder of the test's own.
type desk struct {
	*testing.T
	world assistantWorld
	home  string
	os    string
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	home := t.TempDir()
	return &desk{T: t, home: home, os: "linux", world: assistantWorld{
		store:     consent.At(filepath.Join(home, ".certdoctor", "assistants.json"), output.WritePermission, func(string) bool { return false }),
		program:   func() (string, error) { return "/opt/cert doctor/certdoctor", nil },
		variables: func() ([]string, bool) { return []string{"A=1", "HTTPS_PROXY=http://old:1"}, true },
		save:      output.WriteNew,
	}}
}

// types runs one command line, with standard input a terminal.
func (d *desk) types(args ...string) *harness {
	return invokeAdjusted(nil, report.PrivilegeUnknown, func(env *environment) {
		env.assistants = func() (assistantWorld, error) { return d.world, nil }
		env.platform.OS = d.os
	}, args...)
}

func (d *desk) allowed() assistants.Permission {
	d.Helper()
	p, err := d.world.store.Load()
	if err != nil {
		d.Fatal(err)
	}
	return p
}

// TestAPersonDecidesWhatAssistantsMayDo follows one person through the commands,
// and after each looks at what was kept and at what they were told.
func TestAPersonDecidesWhatAssistantsMayDo(t *testing.T) {
	d := newDesk(t)
	reports := filepath.Join(d.home, "reports")
	if err := os.Mkdir(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		args string
		want assistants.Permission
		says string
	}{
		{"status", assistants.Permission{}, "Turn it on with"},
		{"allow read", assistants.Permission{Read: true}, "run diagnoses             no"},
		{"allow diagnose", assistants.Permission{Read: true, Diagnose: true}, "yes, any address"},
		{"allow diagnose --only *.Example.com,10.0.0.1", assistants.Permission{Read: true, Diagnose: true, Hosts: []string{"*.example.com", "10.0.0.1"}}, "yes, only *.example.com, 10.0.0.1"},
		{"allow diagnose --only b.test --redact", assistants.Permission{Read: true, Diagnose: true, Redact: true, Hosts: []string{"*.example.com", "10.0.0.1", "b.test"}}, "masked in reports"},
		{"allow save --folder " + reports, assistants.Permission{Read: true, Diagnose: true, Redact: true, Hosts: []string{"*.example.com", "10.0.0.1", "b.test"}, Folder: reports}, "yes, only new ones, in " + reports},
		{"deny diagnose", assistants.Permission{Read: true, Redact: true, Hosts: []string{"*.example.com", "10.0.0.1", "b.test"}, Folder: reports}, "When you allow them again: only *.example.com"},
		{"deny save", assistants.Permission{Read: true, Redact: true, Hosts: []string{"*.example.com", "10.0.0.1", "b.test"}}, "save files                no"},
		{"deny", assistants.Permission{Redact: true, Hosts: []string{"*.example.com", "10.0.0.1", "b.test"}}, "decode and read reports   no"},
		{"allow diagnose --any-host --no-redact", assistants.Permission{Read: true, Diagnose: true}, "yes, any address"},
	} {
		got := d.types(append([]string{"mcp"}, strings.Split(step.args, " ")...)...)
		if got.code != exitcode.OK || !strings.Contains(got.stdout.String(), step.says) || got.stderr.Len() > 0 {
			t.Fatalf("mcp %s ended with %v and said\n%s%s", step.args, got.code, &got.stdout, &got.stderr)
		}
		if p := d.allowed(); p.Read != step.want.Read || p.Diagnose != step.want.Diagnose || p.Redact != step.want.Redact || p.Folder != step.want.Folder || !slices.Equal(p.Hosts, step.want.Hosts) {
			t.Fatalf("after mcp %s this is allowed: %+v, want %+v", step.args, p, step.want)
		}
	}
}

// TestAMistypedCommandChangesNothing, and each says what to type.
func TestAMistypedCommandChangesNothing(t *testing.T) {
	d := newDesk(t)
	for args, want := range map[string]struct {
		code exitcode.Code
		says string
	}{
		"bogus":                                {exitcode.Usage, `"bogus" is not a word mcp knows`},
		"allow":                                {exitcode.Usage, "mcp allow needs one of"},
		"allow everything":                     {exitcode.Usage, `not "everything"`},
		"allow read now":                       {exitcode.Usage, `does not take "now"`},
		"allow read --only a.test":             {exitcode.Usage, "mcp allow read does not take --only"},
		"allow read --colour":                  {exitcode.Usage, "-colour"},
		"allow diagnose --folder x":            {exitcode.Usage, "does not take --folder"},
		"allow diagnose --only https://a":      {exitcode.Config, "--only cannot take"},
		"allow diagnose --only a.test,":        {exitcode.Config, "--only cannot take"},
		"allow diagnose --only a --any-host":   {exitcode.Config, "opposite"},
		"allow diagnose --redact --no-redact":  {exitcode.Config, "opposite"},
		"allow save":                           {exitcode.Usage, "needs --folder"},
		"allow save --folder " + d.home + "/x": {exitcode.Config, "there is no folder at that path"},
		"deny read":                            {exitcode.Usage, "mcp deny takes nothing"},
		"status now":                           {exitcode.Usage, "takes nothing after it"},
		"config notepad":                       {exitcode.Usage, "claude-desktop, claude-code"},
		"config codex now":                     {exitcode.Usage, "one app"},
	} {
		got := d.types(append([]string{"mcp"}, strings.Split(args, " ")...)...)
		if got.code != want.code || !strings.Contains(got.stderr.String(), want.says) || got.stdout.Len() > 0 {
			t.Errorf("mcp %s ended with %v and said %q%q, want %v and %q", args, got.code, &got.stdout, &got.stderr, want.code, want.says)
		}
	}
	if _, err := os.Stat(d.world.store.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a mistyped command left the file: %v", err)
	}
}

// TestADamagedFileIsSaidAndWrittenAnew: allowing starts from nothing, so what the
// damaged file may have allowed does not come back.
func TestADamagedFileIsSaidAndWrittenAnew(t *testing.T) {
	d := newDesk(t)
	if err := os.MkdirAll(filepath.Dir(d.world.store.Path()), 0o755); err != nil {
		t.Fatal(err)
	}
	damage := func() {
		if err := os.WriteFile(d.world.store.Path(), []byte(`{"schema":1,"read":true,"diagnose":true`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	damage()
	if got := d.types("mcp", "status"); got.code != exitcode.Config || !strings.Contains(got.stderr.String(), "allowed nothing") {
		t.Errorf("the status of a damaged file is %v, %s", got.code, &got.stderr)
	}
	if got := d.types("mcp", "allow", "read"); got.code != exitcode.OK || !strings.HasPrefix(got.stdout.String(), "The permission that was kept could not be used") {
		t.Errorf("allowing over a damaged file said %s%s", &got.stdout, &got.stderr)
	}
	if p := d.allowed(); !p.Read || p.Diagnose {
		t.Errorf("after it %+v is allowed", p)
	}
	damage()
	if got := d.types("mcp", "deny"); got.code != exitcode.OK || d.allowed().Read {
		t.Errorf("deny over a damaged file ended with %v", got.code)
	}
	d.world.store = consent.At(filepath.Join(d.home, "x", "y", "assistants.json"), output.WritePermission, func(string) bool { return false })
	if got := d.types("mcp", "allow", "read"); got.code != exitcode.IO || !strings.Contains(got.stderr.String(), "was not changed") {
		t.Errorf("a file that cannot be written ended with %v, %s", got.code, &got.stderr)
	}
}

// TestDenyStopsEverythingWhateverWasAllowed is the one command that always has
// to work.
func TestDenyStopsEverythingWhateverWasAllowed(t *testing.T) {
	d := newDesk(t)
	words := [][]string{{"allow", "read"}, {"allow", "diagnose"}, {"allow", "save", "--folder", t.TempDir()}, {"allow", "diagnose", "--only", "a.test"}, {"deny", "save"}, {"allow", "diagnose", "--redact"}}
	err := quick.Check(func(steps []uint8) bool {
		for _, step := range steps[:min(len(steps), 5)] {
			if d.types(append([]string{"mcp"}, words[int(step)%len(words)]...)...).code != exitcode.OK {
				return false
			}
		}
		d.types("mcp", "deny")
		p := d.allowed()
		return !p.Read && !p.Diagnose && p.Folder == ""
	}, &quick.Config{MaxCount: 15})
	if err != nil {
		t.Error(err)
	}
}

// TestAnAppIsGivenTheTextItNeeds puts the text alone on standard output, so it
// can be sent to a file, and what to do with it beside it.
func TestAnAppIsGivenTheTextItNeeds(t *testing.T) {
	d := newDesk(t)
	for _, app := range assistants.Apps() {
		want, ok := app.Setup("/opt/cert doctor/certdoctor", false, func(path string) (string, bool) { return trust.Quoted("linux", path) })
		got := d.types("mcp", "config", app.ID)
		if !ok || got.code != exitcode.OK || got.stdout.String() != want+"\n" {
			t.Errorf("%s: %v, %s, want %s", app.ID, got.code, &got.stdout, want)
		}
		if said := got.stderr.String(); !strings.HasPrefix(said, app.HowTo()) || !strings.Contains(said, "allowed nothing yet") {
			t.Errorf("%s: beside it stands %q", app.ID, said)
		}
	}
	d.types("mcp", "allow", "read")
	if said := d.types("mcp", "config", "codex").stderr.String(); strings.Contains(said, "nothing yet") {
		t.Errorf("once it is allowed it still says %q", said)
	}
	list := d.types("mcp", "config").stdout.String()
	for _, app := range assistants.Apps() {
		if !strings.Contains(list, "certdoctor mcp config "+app.ID+" ") {
			t.Errorf("the list leaves %s out", app.ID)
		}
	}
	d.world.program = func() (string, error) { return "/opt/a\nb", nil }
	if got := d.types("mcp", "config", "claude-code"); got.code != exitcode.Config || !strings.Contains(got.stderr.String(), "plain name") {
		t.Errorf("a path no terminal takes ended with %v, %s", got.code, &got.stderr)
	}
	d.world.program = func() (string, error) { return "", errors.New("gone") }
	if got := d.types("mcp", "config", "codex"); got.code != exitcode.Runtime {
		t.Errorf("a program without a path ended with %v", got.code)
	}
}

// TestTheHelpOfMcpNamesEveryWord, and a person who types the line of an app gets
// it instead of a program that waits.
func TestTheHelpOfMcpNamesEveryWord(t *testing.T) {
	d := newDesk(t)
	help := d.types("mcp", "--help").stdout.String()
	for verb := range assistantVerbs {
		if !strings.Contains(help, "certdoctor mcp "+verb) {
			t.Errorf("the help leaves out %s", verb)
		}
	}
	for what, switches := range allowances {
		if !strings.Contains(help, "certdoctor mcp allow "+what) {
			t.Errorf("the help leaves out allow %s", what)
		}
		for _, name := range switches {
			if !strings.Contains(help, "--"+name) {
				t.Errorf("the help leaves out --%s", name)
			}
		}
	}
	for line := range strings.Lines(help) {
		if len(line) > 81 {
			t.Errorf("the line %q is longer than a terminal of 80", line)
		}
	}
	if typed := d.types("mcp"); typed.code != exitcode.OK || typed.stdout.String() != help {
		t.Errorf("mcp at a terminal ended with %v and said %s", typed.code, &typed.stdout)
	}
	if got := invoke("mcp"); got.code != exitcode.Runtime {
		t.Errorf("a build without assistants ended with %v", got.code)
	}
}

// stays is an app that keeps its end open until something happened.
type stays struct{ until chan struct{} }

func (s stays) Read([]byte) (int, error) {
	<-s.until
	return 0, io.EOF
}

// answered is standard output that lets an app go once every line it sent has
// its answer. No clock decides, so a slow machine changes nothing.
type answered struct {
	to    io.Writer
	left  int
	until chan struct{}
}

func (a *answered) Write(p []byte) (int, error) {
	if a.left > 0 {
		if a.left -= bytes.Count(p, []byte{'\n'}); a.left <= 0 {
			close(a.until)
		}
	}
	return a.to.Write(p)
}

// speaks sends an app's lines to the server and answers with what came back. An
// app without an end of its own leaves once it was answered.
func (d *desk) speaks(app stays, homeless error, lines ...string) (*harness, string) {
	h := invokeAdjusted(nil, report.PrivilegeUnknown, func(env *environment) {
		env.assistants = func() (assistantWorld, error) { return d.world, homeless }
		env.platform.OS = d.os
		if app.until == nil {
			app.until = make(chan struct{})
			env.stdout = &answered{env.stdout, len(lines), app.until}
		}
		env.stdin = func() (io.Reader, error) {
			return io.MultiReader(strings.NewReader(strings.Join(lines, "\n")+"\n"), app), nil
		}
	}, "mcp")
	return h, h.stdout.String()
}

const (
	hello     = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	callsTool = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"NAME","arguments":ARGUMENTS}}`
)

func calling(tool, arguments string) string {
	return strings.NewReplacer("NAME", tool, "ARGUMENTS", arguments).Replace(callsTool)
}

// TestARunForAnAssistantGetsTheAccountsVariablesAndItsOwn goes from the line of
// an app to the process, whose environment is what the report will be about.
func TestARunForAnAssistantGetsTheAccountsVariablesAndItsOwn(t *testing.T) {
	d := newDesk(t)
	d.types("mcp", "allow", "diagnose", "--only", "127.0.0.1")
	var got []string
	app := stays{make(chan struct{})}
	d.world.run = func(_ context.Context, args []string, _ []byte, env []string) child.Process {
		got = append(slices.Clone(args), env...)
		close(app.until)
		return child.Process{Printed: []byte("certdoctor: planted")}
	}
	h, _ := d.speaks(app, nil, hello, calling("diagnose", `{"address":"https://127.0.0.1","with_variables":{"HTTPS_PROXY":"","NO_PROXY":"x"}}`))
	if h.code != exitcode.OK {
		t.Fatalf("the server ended with %v", h.code)
	}
	if want := []string{"--json", "--timeout=60", "--", "https://127.0.0.1", "A=1", "NO_PROXY=x"}; !slices.Equal(got, want) {
		t.Errorf("the run got %q, want %q", got, want)
	}
}

// TestAProxyIsReadAsARunReadsIt, against the person's list. The first value was
// localhost to the server and 127.0.0.1 to the run.
func TestAProxyIsReadAsARunReadsIt(t *testing.T) {
	d := newDesk(t)
	d.types("mcp", "allow", "diagnose", "--only", "localhost")
	runs := 0
	d.world.run = func(context.Context, []string, []byte, []string) child.Process {
		runs++
		return child.Process{Printed: []byte("certdoctor: planted")}
	}
	for value, on := range map[string]bool{
		"localhost:1/x=127.0.0.1:8080": false, "http://localhost@evil.test:1": false, ":8080": false,
		"http://localhost:8080": true, "LOCALHOST:1": true, "http://bob:pw@localhost": true, "": true,
	} {
		before := runs
		_, said := d.speaks(stays{}, nil, hello, calling("diagnose", `{"address":"https://localhost","with_variables":{"HTTPS_PROXY":"`+value+`"}}`))
		if ran := runs > before; ran != on || strings.Contains(said, "is not on it") == on {
			t.Errorf("the proxy %q: ran %v, want %v, and said %s", value, ran, on, said)
		}
	}
}

// TestAnErrorIsMaskedByTheProgramsOwnRules, when the person asks for it.
func TestAnErrorIsMaskedByTheProgramsOwnRules(t *testing.T) {
	d := newDesk(t)
	d.world.run = func(context.Context, []string, []byte, []string) child.Process {
		return child.Process{Program: "/home/bob/certdoctor", Missing: true}
	}
	for wish, want := range map[string]string{"--no-redact": "/home/bob/certdoctor is not", "--redact": "/home/[name-1]/certdoctor is not"} {
		d.types("mcp", "allow", "diagnose", wish)
		if _, said := d.speaks(stays{}, nil, hello, calling("decode_jwt", `{"text":"x"}`)); !strings.Contains(said, want) {
			t.Errorf("with %s it says %s, want %q", wish, said, want)
		}
	}
}

// TestTheFolderIsJudgedAtEveryUse: it was a good one when it was opened, and by
// the time a report is saved something else may stand there.
func TestTheFolderIsJudgedAtEveryUse(t *testing.T) {
	d := newDesk(t)
	reports := filepath.Join(d.home, "reports")
	if err := os.Mkdir(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reports, "a.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.types("mcp", "allow", "save", "--folder", reports)
	if _, said := d.speaks(stays{}, nil, hello, calling("list_reports", `{}`)); !strings.Contains(said, "a.json") {
		t.Errorf("the folder is listed as %s", said)
	}
	if err := os.RemoveAll(reports); err != nil {
		t.Fatal(err)
	}
	if _, said := d.speaks(stays{}, nil, hello, calling("list_reports", `{}`)); !strings.Contains(said, "there is no folder at that path") {
		t.Errorf("a folder that is gone is listed as %s", said)
	}
}

// TestTheServerRefusesWithoutAPlaceForThePermission, rather than ending: an app
// shows a server that ended as broken and says nothing about why.
func TestTheServerRefusesWithoutAPlaceForThePermission(t *testing.T) {
	d := newDesk(t)
	h, said := d.speaks(stays{}, errors.New("this account has no home folder"), hello, calling("get_status", `{}`))
	if h.code != exitcode.OK || !strings.Contains(said, "This account has no home folder.") {
		t.Errorf("the server ended with %v and said %s", h.code, said)
	}
	if got := invokeAdjusted(nil, report.PrivilegeUnknown, func(env *environment) {
		env.assistants = func() (assistantWorld, error) { return assistantWorld{}, errors.New("no home folder") }
	}, "mcp", "status"); got.code != exitcode.Config {
		t.Errorf("mcp status without a home folder ended with %v", got.code)
	}
	broken := invokeAdjusted(nil, report.PrivilegeUnknown, func(env *environment) {
		env.assistants = func() (assistantWorld, error) { return d.world, nil }
		env.stdin = func() (io.Reader, error) { return nil, errors.New("closed") }
	}, "mcp")
	if broken.code != exitcode.IO {
		t.Errorf("without standard input it ended with %v", broken.code)
	}
}

// TestTheHostIsReadAsARunReadsIt, credentials and all: what the list of hosts is
// held against has to be the host that is looked up.
func TestTheHostIsReadAsARunReadsIt(t *testing.T) {
	for address, want := range map[string]string{
		"https://Example.com:8443/a":                      "example.com",
		"https://good.test@evil.test/":                    "evil.test",
		"https://good.test:x@evil.test":                   "evil.test",
		"http://[::1]:80":                                 "::1",
		"https://b" + string(rune(0xfc)) + "cher.example": "xn--bcher-kva.example",
	} {
		if got, err := hostOfAddress(address); err != nil || got != want {
			t.Errorf("%s is about %q, %v, want %q", address, got, err, want)
		}
	}
	if _, err := hostOfAddress("ftp://bob:hunter2@x"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a refusal repeats the password: %v", err)
	}
	names := runtimeNames()
	if !slices.Contains(names, "git") || len(names) != len(slices.Compact(slices.Sorted(slices.Values(names)))) {
		t.Errorf("the programs are %q", names)
	}
}

// FuzzAssistantCommand types anything after mcp. It ends with a code of the
// table, prints on one of the two channels, and allows something only for a
// command that starts with allow.
func FuzzAssistantCommand(f *testing.F) {
	for _, seed := range []string{"allow\nread", "allow\ndiagnose\n--only\n*.a.test", "deny", "status", "config\ncodex", "allow\nsave\n--folder\n.", "--help"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		args := strings.Split(typed, "\n")
		if len(args) > 6 || slices.Contains(args, "--folder") && len(args) > 3 {
			return
		}
		d := newDesk(t)
		got := d.types(append([]string{"mcp"}, args...)...)
		if !slices.Contains([]exitcode.Code{exitcode.OK, exitcode.Usage, exitcode.Config}, got.code) {
			t.Fatalf("mcp %q ended with %v: %s", args, got.code, &got.stderr)
		}
		if (got.code == exitcode.OK) != (got.stdout.Len() > 0) {
			t.Errorf("mcp %q ended with %v and printed %q", args, got.code, &got.stdout)
		}
		if d.allowed().Read && args[0] != "allow" {
			t.Errorf("mcp %q allowed something", args)
		}
	})
}
