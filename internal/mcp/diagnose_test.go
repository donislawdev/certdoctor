package mcp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/machine"
)

// TestADiagnosisIsRunTheWayItWasAskedFor holds the command line a call turns
// into, switch by switch.
func TestADiagnosisIsRunTheWayItWasAskedFor(t *testing.T) {
	masked := everything
	masked.Redact = true
	for _, c := range []struct {
		name   string
		allows assistants.Permission
		in     object
		want   []string
		set    map[string]string
	}{
		{"an address alone", everything, object{"address": "https://example.com/a?b=c"},
			[]string{"--json", "--timeout=60", "--", "https://example.com/a?b=c"}, nil},
		{"every option", everything, object{"address": "https://example.com", "timeout_seconds": 5, "pac_url": "http://pac.example.com/p", "with_variables": object{"HTTPS_PROXY": "http://p.example.com:1"}},
			[]string{"--json", "--timeout=5", "--pac-url=http://pac.example.com/p", "--", "https://example.com"}, map[string]string{"HTTPS_PROXY": "http://p.example.com:1"}},
		{"names masked", masked, object{"address": "https://example.com"},
			[]string{"--json", "--timeout=60", "--redact", "--", "https://example.com"}, nil},
	} {
		s := serve(t, c.allows)
		s.must("diagnose", c.in)
		ran := s.runs()
		if len(ran) != 1 || !slices.Equal(ran[0].args, c.want) || !maps.Equal(ran[0].set, c.set) {
			t.Errorf("%s: ran %q, want %q with %v", c.name, ran, c.want, c.set)
		}
	}
}

// TestTheSummarySaysWhatTheReportSays compares the short answer with the
// document it was made from, for each of the three reports there are.
func TestTheSummarySaysWhatTheReportSays(t *testing.T) {
	for name, want := range map[string]struct {
		result, decided string
		trust, refuse   float64
	}{
		"example-com":    {"FAIL", "L5", 12, 1},
		"untrusted-root": {"FAIL", "L5", 0, 16},
		"wrong-host":     {"FAIL", "L4", 17, 0},
	} {
		s := serve(t, everything)
		s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, name)} }
		got := s.must("diagnose", sample["diagnose"])
		if got["result"] != want.result || got["decided_by"] != want.decided || got["exit_code"] != 4.0 || len(got["layers"].([]any)) != 6 {
			t.Errorf("%s: the summary is %v", name, got)
		}
		stores := got["trust_stores"].(object)
		counted := stores["trust_the_server"].(float64) + stores["do_not_trust_it"].(float64) + stores["not_assessed"].(float64) + stores["check_no_certificate"].(float64)
		if stores["trust_the_server"] != want.trust || stores["do_not_trust_it"] != want.refuse {
			t.Errorf("%s: %v stores trust and %v refuse, want %v and %v", name, stores["trust_the_server"], stores["do_not_trust_it"], want.trust, want.refuse)
		}
		rows := s.must("read_report", object{"report": "r1", "part": "stores"})
		if rows["all"] != counted {
			t.Errorf("%s: the summary counts %v stores and the report has %v", name, counted, rows["all"])
		}
		if strings.Contains(got["started"].(string), ".") {
			t.Errorf("%s: started at %v", name, got["started"])
		}
	}
}

// TestAHostOffTheListIsNeverAsked tries every way an assistant could name a
// host, against a list that leaves it out. Nothing may run.
func TestAHostOffTheListIsNeverAsked(t *testing.T) {
	p := everything
	p.Hosts = []string{"*.example.com"}
	s := serve(t, p)
	good := "https://a.example.com"
	for name, c := range map[string]struct {
		tool string
		in   object
	}{
		"the address":        {"diagnose", object{"address": "https://other.test"}},
		"one of several":     {"diagnose_many", object{"addresses": []string{good, "https://other.test"}}},
		"a proxy":            {"diagnose", object{"address": good, "with_variables": object{"HTTPS_PROXY": "http://other.test:8080"}}},
		"a proxy, bare":      {"diagnose", object{"address": good, "with_variables": object{"http_proxy": "other.test:8080"}}},
		"a proxy, SOCKS":     {"diagnose", object{"address": good, "with_variables": object{"ALL_PROXY": "socks5://other.test"}}},
		"a proxy, signed in": {"diagnose", object{"address": good, "with_variables": object{"HTTPS_PROXY": "http://a.example.com@other.test:8080"}}},
	} {
		out, refused := s.call(c.tool, c.in)
		if !strings.Contains(refused, "other.test") || !strings.Contains(refused, "--only other.test") {
			t.Errorf("%s: answered %v %q", name, out, refused)
		}
	}
	if ran := s.runs(); len(ran) != 0 {
		t.Fatalf("something was run: %v", ran)
	}
	// A script is not taken at all: its own address may be on the list, and what
	// it names is known only once it ran.
	for _, script := range []string{"http://other.test/p.pac", "http://b.example.com/p.pac"} {
		s.refused("diagnose", object{"address": good, "pac_url": script}, "pac_url is not taken", "a script decides by itself")
	}
	if ran := s.runs(); len(ran) != 0 {
		t.Fatalf("something was run: %v", ran)
	}
	// What is on the list, and what names no host at all, goes through.
	s.must("diagnose", object{"address": good, "with_variables": object{"HTTPS_PROXY": "http://b.example.com:1", "NO_PROXY": "other.test", "http_proxy": ""}})
}

// TestTheCommandThatAddsAHostIsSafeToPaste: an assistant chose the host, a person
// types the command. Whatever the host is, what stands in the command is a name
// the list takes, and never a pattern for a whole domain.
func TestTheCommandThatAddsAHostIsSafeToPaste(t *testing.T) {
	const before = "certdoctor mcp allow diagnose --only "
	for host, want := range map[string]string{
		"other.test": "other.test", "OTHER.test": "other.test", "::1": "::1", "10.0.0.1": "10.0.0.1",
		"x&calc": "", "x;id": "", "$(id)": "", "a b": "", "*.example.com": "", "*": "", "": "", "fe80::1%eth0": "",
	} {
		_, after, told := strings.Cut(notOnTheList(host).Error(), before)
		if got, _, _ := strings.Cut(after, `"`); got != want || told != (want != "") {
			t.Errorf("the host %q is told as %q", host, got)
		}
	}
	err := quick.Check(func(host string) bool {
		_, after, told := strings.Cut(notOnTheList(host).Error(), before)
		got, _, _ := strings.Cut(after, `"`)
		return !told || got != "" && !strings.ContainsFunc(got, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune(".:-_", r)
		})
	}, nil)
	if err != nil {
		t.Error(err)
	}
}

// TestTheVariablesAnAssistantMaySetAreTheReportsOwn holds the two lists - the
// ones it may set and the ones it may not, each with a reason - to everything a
// report reads, so a variable added there is asked about here.
func TestTheVariablesAnAssistantMaySetAreTheReportsOwn(t *testing.T) {
	both := append(settable(), slices.Collect(maps.Keys(notForAssistants))...)
	slices.Sort(both)
	all := slices.Sorted(slices.Values(machine.Variables()))
	if !slices.Equal(both, all) {
		t.Errorf("the lists hold %q and a report reads %q", both, all)
	}
	for name, why := range notForAssistants {
		if why == "" || slices.Contains(settable(), name) {
			t.Errorf("%s has no reason or stands on both lists", name)
		}
	}
	// What makes a program run something else is known, and none of it may be set.
	for _, name := range []string{"NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "PATH", "PYTHONPATH", "PYTHONSTARTUP", "LD_PRELOAD", "JAVA_HOME", "OPENSSL_CONF", "GIT_SSH_COMMAND"} {
		if slices.Contains(settable(), name) {
			t.Errorf("an assistant may set %s", name)
		}
	}
}

// TestAVariableThatReachesFurtherIsRefused, and the refusal never repeats the
// value, which may be a password.
func TestAVariableThatReachesFurtherIsRefused(t *testing.T) {
	s := serve(t, everything)
	for name, c := range map[string]struct{ variable, value, says string }{
		"runs other code":       {"NODE_OPTIONS", "--require hunter2", "run other code"},
		"not one of them":       {"PATH", "hunter2", "It takes: HTTP_PROXY"},
		"another computer":      {"NODE_EXTRA_CA_CERTS", `\\hunter2\share\ca.pem`, "another computer"},
		"another, with slashes": {"SSL_CERT_FILE", "//hunter2/share/ca.pem", "another computer"},
		"another, mixed":        {"SSL_CERT_FILE", `\/hunter2/share`, "another computer"},
		"another, by device":    {"SSL_CERT_FILE", `\??\UNC\hunter2\share`, "another computer"},
		"another, second":       {"SSL_CERT_DIR", `C:\a;\\hunter2\b`, "another computer"},
		"another, in quotes":    {"PIP_CERT", ` "\\hunter2\b"`, "another computer"},
		"a line break":          {"NO_PROXY", "a\nhunter2", "line break"},
		"far too long":          {"NO_PROXY", strings.Repeat("hunter2", 2000), "longer than 8192"},
	} {
		_, refused := s.call("diagnose", object{"address": "https://example.com", "with_variables": object{c.variable: c.value}})
		if !strings.Contains(refused, c.says) || !strings.Contains(refused, c.variable) || strings.Contains(refused, "hunter2") {
			t.Errorf("%s: refused with %q, want %q and no value", name, refused, c.says)
		}
	}
	if len(s.runs()) != 0 {
		t.Error("something was run")
	}
	for name, value := range map[string]string{"NODE_EXTRA_CA_CERTS": `C:\certs\ca.pem`, "SSL_CERT_FILE": "/etc/ssl/ca.pem", "HTTPS_PROXY": "http://bob:pw@proxy:8080", "NO_PROXY": "localhost,.example.com"} {
		s.must("diagnose", object{"address": "https://example.com", "with_variables": object{name: value}})
	}
}

// TestNoPathToAnotherComputerGetsThrough is the rule above for every rest of a
// path and every spelling of its beginning.
func TestNoPathToAnotherComputerGetsThrough(t *testing.T) {
	starts := []string{`\\`, `//`, `\/`, `/\`, `\??\`, `/??/`, ` \\`, `"\\`, `'//`, `C:\x;\\`, `/a,//`}
	err := quick.Check(func(which uint8, rest string) bool {
		return leavesThisComputer(starts[int(which)%len(starts)] + rest)
	}, nil)
	if err != nil {
		t.Error(err)
	}
	// The canary: the rule is not one that refuses everything.
	for _, stays := range []string{"", `C:\a\\b`, "/a//b", "http://proxy:1", "a,b;c", `C:/x`} {
		if leavesThisComputer(stays) {
			t.Errorf("%q was taken for a path to another computer", stays)
		}
	}
}

// TestAReportMadeWithOtherTrustSaysSo, and a proxy is no such thing.
func TestAReportMadeWithOtherTrustSaysSo(t *testing.T) {
	s := serve(t, everything)
	const says = "had NODE_EXTRA_CA_CERTS, NODE_USE_SYSTEM_CA set for it alone"
	got := s.must("diagnose", object{"address": "https://example.com", "with_variables": object{"NODE_USE_SYSTEM_CA": "1", "NODE_EXTRA_CA_CERTS": "/tmp/ca.pem", "HTTPS_PROXY": "http://p:1"}})
	if notes := fmt.Sprint(got["notes"]); !strings.Contains(notes, says) {
		t.Errorf("the notes are %s, want %q in them", notes, says)
	}
	got = s.must("diagnose", object{"address": "https://example.com", "with_variables": object{"HTTPS_PROXY": "http://p:1", "NO_PROXY": "x"}})
	if notes := fmt.Sprint(got["notes"]); strings.Contains(notes, "set for it alone") {
		t.Errorf("of a proxy the notes say %s", notes)
	}
}

// TestSeveralAddressesAreReadBeforeTheFirstIsAsked, so a mistake in the last one
// does not cost the time of the others.
func TestSeveralAddressesAreReadBeforeTheFirstIsAsked(t *testing.T) {
	s := serve(t, everything)
	s.refused("diagnose_many", object{"addresses": []string{"https://example.com", "example.com"}}, "addresses[1]", "None was diagnosed")
	s.refused("diagnose_many", object{"addresses": []string{}}, "1 to 20 addresses, and this one has 0")
	s.refused("diagnose_many", object{"addresses": slices.Repeat([]string{"https://example.com"}, 21)}, "this one has 21")
	s.refused("diagnose", object{"address": "https://example.com/" + strings.Repeat("a", longestAddress)}, "longer than")
	s.refused("diagnose", object{"address": "https://example.com", "timeout_seconds": 601}, "from 0 to 600")
	if len(s.runs()) != 0 {
		t.Error("something was run")
	}
}

// TestOneAddressThatFailsLeavesTheOthersTheirReports is a list where the second
// run breaks.
func TestOneAddressThatFailsLeavesTheOthersTheirReports(t *testing.T) {
	s := serve(t, everything)
	whole := s.answers
	s.answers = func(ctx context.Context, r ranWith) child.Process {
		if r.args[len(r.args)-1] == "https://b.example.com" {
			return child.Process{Printed: []byte("certdoctor: internal failure"), Code: exitcode.Runtime.Int()}
		}
		return whole(ctx, r)
	}
	got := s.must("diagnose_many", object{"addresses": []string{"https://a.example.com", "https://b.example.com", "https://c.example.com"}})
	lines := got["reports"].([]any)
	if len(lines) != 3 || lines[0].(object)["report"] != "r1" || lines[2].(object)["report"] != "r2" {
		t.Fatalf("the answer is %v", lines)
	}
	broken := lines[1].(object)
	if broken["report"] != nil || broken["address"] != "b.example.com" || !strings.Contains(broken["failed"].(string), "internal failure") {
		t.Errorf("the one that broke is %v", broken)
	}
}

// TestWhyThereIsNoReport walks what a run can leave behind instead of one.
func TestWhyThereIsNoReport(t *testing.T) {
	for name, c := range map[string]struct {
		p    child.Process
		says string
	}{
		"gone":              {child.Process{Program: "/x/certdoctor", Missing: true}, "is not there any more"},
		"not started":       {child.Process{Program: "/x/certdoctor", StartFailed: errors.New("access denied")}, "did not start"},
		"without end":       {child.Process{OutTooLong: true, Out: []byte("{")}, "longer than 32 MiB"},
		"a refusal":         {child.Process{Printed: []byte("certdoctor: the port is out of range\n"), Code: exitcode.Usage.Int()}, "The port is out of range."},
		"a crash":           {child.Process{Printed: []byte("panic: x"), Code: exitcode.Runtime.Int()}, "exit code 1, RUNTIME"},
		"a silent end":      {child.Process{Code: -1}, "It said: nothing"},
		"not JSON":          {child.Process{Out: []byte("hello")}, "is not a report"},
		"cut in the middle": {child.Process{Out: report(t, "example-com")[:2000]}, "is not a report"},
		"another version":   {child.Process{Out: report(t, "example-com", func(d object) { d["schema_version"] = "3.0" })}, "Close the app, open it again"},
	} {
		s := serve(t, everything)
		s.answers = func(context.Context, ranWith) child.Process { return c.p }
		s.refused("diagnose", sample["diagnose"], c.says)
		if listed := s.must("list_reports", nil)["reports"].([]any); len(listed) != 0 {
			t.Errorf("%s: a report was kept all the same: %v", name, listed)
		}
	}
}

// TestCheckAgainAsksTheSameAndSaysWhatChanged, with other variables when they
// are given.
func TestCheckAgainAsksTheSameAndSaysWhatChanged(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", object{"address": "https://example.com", "timeout_seconds": 7, "with_variables": object{"HTTPS_PROXY": "http://p:1"}})
	same := s.must("check_again", object{"report": "r1"})
	if same["changes"].(object)["nothing_changed"] != true {
		t.Errorf("the same report twice changed in %v", same["changes"])
	}
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "wrong-host")} }
	other := s.must("check_again", object{"report": "r1", "with_variables": object{}})
	changes := other["changes"].(object)
	if changes["nothing_changed"] != false || len(changes["trust_stores"].([]any)) == 0 || changes["server_certificate"] == nil {
		t.Errorf("another report changed only in %v", changes)
	}
	ran := s.runs()
	if !slices.Equal(ran[0].args, ran[1].args) || !maps.Equal(ran[0].set, ran[1].set) || !slices.Equal(ran[0].args, ran[2].args) || len(ran[2].set) != 0 {
		t.Errorf("the runs were %q", ran)
	}
	s.refused("check_again", object{"report": "r9"}, "There is no report \"r9\" here", "r1, r2, r3")
}

// TestWhatARunMayNotHaveSeenIsSaid is the notes a model needs before it draws a
// conclusion from a report.
func TestWhatARunMayNotHaveSeenIsSaid(t *testing.T) {
	noVariable := func(d object) {
		for _, f := range d["layers"].([]any)[0].(object)["findings"].([]any) {
			if v, ok := f.(object)["environment_variable"].(object); ok {
				v["set"] = false
			}
		}
	}
	for _, c := range []struct {
		system string
		stale  bool
		edits  []func(object)
		says   []string
	}{
		{"windows", false, []func(object){noVariable}, nil},
		{"windows", true, nil, []string{"may have had its old value"}},
		{"linux", false, []func(object){noVariable}, []string{"No variable about proxies or trust reached this run"}},
		{"darwin", true, []func(object){noVariable}, []string{"may have had its old value", "No variable about proxies or trust reached this run"}},
	} {
		s := serve(t, everything)
		s.System = c.system
		s.answers = func(context.Context, ranWith) child.Process {
			return child.Process{Out: report(t, "example-com", c.edits...), OldVariables: c.stale}
		}
		notes, _ := s.must("diagnose", sample["diagnose"])["notes"].([]any)
		if len(notes) != len(c.says) {
			t.Fatalf("on %s with stale %v the notes are %v", c.system, c.stale, notes)
		}
		for i, says := range c.says {
			if !strings.Contains(fmt.Sprint(notes[i]), says) {
				t.Errorf("on %s note %d is %v, want %q", c.system, i, notes[i], says)
			}
		}
	}
}
