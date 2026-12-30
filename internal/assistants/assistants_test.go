package assistants

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/quick"
)

// TestAnythingButTheFileThisProgramWritesAllowsNothing - off is the answer to
// every doubt.
func TestAnythingButTheFileThisProgramWritesAllowsNothing(t *testing.T) {
	const whole = `{"schema":1,"read":true,"diagnose":true,"hosts":["example.com"],"redact":true,"folder":"C:/reports"}`
	want := Permission{Read: true, Diagnose: true, Hosts: []string{"example.com"}, Redact: true, Folder: "C:/reports"}
	// The canary: the same file unchanged is used, so the refusals below are
	// about what was changed in each.
	if p, err := Parse([]byte(whole)); err != nil || !reflect.DeepEqual(p, want) {
		t.Fatalf("the file as this program writes it was read as %+v, %v", p, err)
	}
	for what, content := range map[string]string{
		"nothing":                   "",
		"half of it":                whole[:40],
		"something after it":        whole + "{}",
		"another version":           strings.Replace(whole, `"schema":1`, `"schema":2`, 1),
		"no version":                strings.Replace(whole, `"schema":1,`, "", 1),
		"a yes":                     strings.Replace(whole, `"read":true`, `"read":"yes"`, 1),
		"a number":                  strings.Replace(whole, `"read":true`, `"read":1`, 1),
		"a key twice":               strings.Replace(whole, `"read":true`, `"read":false,"read":true`, 1),
		"a key nobody knows":        strings.Replace(whole, `"read":true`, `"read":true,"write":true`, 1),
		"a key in capitals":         strings.Replace(whole, `"read"`, `"Read"`, 1),
		"a host it does not write":  strings.Replace(whole, `example.com`, `https://example.com`, 1),
		"a host in capitals":        strings.Replace(whole, `example.com`, `Example.com`, 1),
		"more hosts than there are": strings.Replace(whole, `"example.com"`, strings.Repeat(`"a.example.com",`, MaxHosts)+`"b.example.com"`, 1),
		"far too long":              strings.Replace(whole, `C:/reports`, strings.Repeat("a", MaxFile), 1),
		"a list":                    "[" + whole + "]",
	} {
		if p, err := Parse([]byte(content)); err == nil || !reflect.DeepEqual(p, Permission{}) {
			t.Errorf("%s: read as %+v, %v", what, p, err)
		}
	}
	if p, err := Parse([]byte(strings.Replace(whole, `"read":true`, `"read":false`, 1))); err != nil || p.Diagnose {
		t.Errorf("diagnosing without reading was read as %+v, %v", p, err)
	}
}

// TestAPermissionComesBackAsItWasWritten, for any permission this program can
// make.
func TestAPermissionComesBackAsItWasWritten(t *testing.T) {
	there := func(read, diagnose, redact bool, folder string, names []uint16) bool {
		p := Permission{Read: read, Diagnose: read && diagnose, Redact: redact, Folder: strings.ToValidUTF8(folder, "?")}
		for _, n := range names[:min(len(names), MaxHosts)] {
			p.Hosts = With(p.Hosts, []string{fmt.Sprintf("host-%d.example.com", n)})
		}
		content, err := p.Written()
		if err != nil {
			t.Logf("%+v is not written: %v", p, err)
			return false
		}
		back, err := Parse(content)
		return err == nil && reflect.DeepEqual(back, p)
	}
	if err := quick.Check(there, nil); err != nil {
		t.Error(err)
	}
	if _, err := (Permission{Hosts: make([]string, MaxHosts+1)}).Written(); err == nil {
		t.Error("a list longer than is read was written")
	}
	if _, err := (Permission{Folder: strings.Repeat("a", MaxFile)}).Written(); err == nil {
		t.Error("a file longer than is read was written")
	}
	if _, err := (Permission{Folder: "\xff"}).Written(); err == nil {
		t.Error("a folder that is not text was written")
	}
}

// TestAHostIsReadOneWay is what a person may type for a host, and what they are
// told when it is not one.
func TestAHostIsReadOneWay(t *testing.T) {
	for typed, want := range map[string]string{
		"example.com":        "example.com",
		" Example.COM. ":     "example.com",
		"*.Example.com":      "*.example.com",
		"za\u017c.example":   "xn--za-xva.example",
		"my_host":            "my_host",
		"10.0.0.5":           "10.0.0.5",
		"[2001:DB8::1]":      "2001:db8::1",
		"2001:db8:0:0::1":    "2001:db8::1",
		"::ffff:10.0.0.5":    "10.0.0.5",
		"localhost":          "localhost",
		"*.internal.example": "*.internal.example",
	} {
		if got, err := ReadPattern(typed); err != nil || got != want {
			t.Errorf("%q was read as %q, %v, want %q", typed, got, err, want)
		}
	}
	for typed, says := range map[string]string{
		"": "leave the list out", "*": "leave the list out", "*.": "leave the list out",
		"https://example.com":      "the host alone",
		"example.com/path":         "the host alone",
		"user@example.com":         "the host alone",
		"example.com:8443":         "Leave the port out",
		"*.10.0.0.5":               "nothing is below an address",
		"*.0.5":                    "ends in a number",
		"300.1.2.3":                "ends in a number",
		"a..b":                     "letters, digits",
		"foo*.example.com":         "only at the start",
		"*.*.example.com":          "only at the start",
		"exa mple.com":             "letters, digits",
		strings.Repeat("a", 64):    "letters, digits",
		strings.Repeat("a.", 200):  "longer than any name",
		"fe80::1%eth0":             "carries a zone",
		"a\u0301.example":          "combining mark",
		"example.com, example.org": "letters, digits",
	} {
		if got, err := ReadPattern(typed); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%q was read as %q, %v, want a refusal saying %q", typed, got, err, says)
		}
	}
}

// TestAHostIsOnTheListOrItIsNot - the list decides what a diagnosis may be
// about, so what is almost on it is not on it.
func TestAHostIsOnTheListOrItIsNot(t *testing.T) {
	p := Permission{Hosts: []string{"example.com", "*.corp.example", "10.0.0.5", "2001:db8::1", "xn--za-xva.example"}}
	for host, want := range map[string]bool{
		"example.com": true, "EXAMPLE.com.": true, "a.corp.example": true, "a.b.corp.example": true,
		"10.0.0.5": true, "[2001:db8::1]": true, "2001:db8:0::1": true, "::ffff:10.0.0.5": true, "za\u017c.example": true,
		"corp.example": false, "evilcorp.example": false, ".corp.example": false, "a.example.com": false,
		"example.com.evil.example": false, "10.0.0.50": false, "10.0.0.05": false, "167772165": false,
		"": false, "*": false, "*.corp.example": false, "example.com:443": false, "exam ple.com": false,
	} {
		if got := p.Allows(host); got != want {
			t.Errorf("%q on the list: %v, want %v", host, got, want)
		}
	}
	if !(Permission{}).Allows("anything at all") {
		t.Error("an empty list has to let every host through")
	}
}

// TestWhatIsTakenBackStopsWhatRestedOnIt - work goes on only while nothing it
// was allowed under was taken back.
func TestWhatIsTakenBackStopsWhatRestedOnIt(t *testing.T) {
	given := Permission{Read: true, Diagnose: true}
	for what, c := range map[string]struct {
		now  Permission
		want bool
	}{
		"nothing changed":       {given, true},
		"more is allowed":       {Permission{Read: true, Diagnose: true, Folder: "/a"}, true},
		"everything taken back": {Permission{}, false},
		"diagnosing taken back": {Permission{Read: true}, false},
		"masking asked for":     {Permission{Read: true, Diagnose: true, Redact: true}, false},
	} {
		if got := c.now.Within(given); got != c.want {
			t.Errorf("%s: %v, want %v", what, got, c.want)
		}
	}
	if masked := (Permission{Read: true, Redact: true}); !(Permission{Read: true}).Within(masked) || !masked.Within(masked) {
		t.Error("work with names masked stopped, and nothing it rests on was taken back")
	}
}

// TestEveryAppGetsATextItCanRead checks the text of each app the way the app
// reads it: JSON as JSON, a line as a line, the program by its full path.
func TestEveryAppGetsATextItCanRead(t *testing.T) {
	const program = `C:\Program Files\Cert Doctor\certdoctor.exe`
	quote := func(path string) (string, bool) { return `"` + path + `"`, !strings.Contains(path, "%") }
	seen := map[string]bool{}
	for _, a := range Apps() {
		if seen[a.ID] || a.Name == "" {
			t.Errorf("the app %q is on the list twice or has no name", a.ID)
		}
		seen[a.ID] = true
		text, ok := a.Setup(program, true, quote)
		if !ok || a.HowTo() == "" {
			t.Errorf("%s: %q, how to: %q", a.ID, text, a.HowTo())
		}
		if found, known := AppByID(a.ID); !known || found.Name != a.Name {
			t.Errorf("%s is not found by its id", a.ID)
		}
		switch {
		case a.Way() == RunIt:
			if want := `claude mcp add --transport stdio --scope user cert-doctor "--" "` + program + `" mcp`; text != want {
				t.Errorf("%s: %q, want %q", a.ID, text, want)
			}
		case a.Way() == FillIn:
			if text != "command: "+program+"\narguments: mcp" {
				t.Errorf("%s: %q", a.ID, text)
			}
		case strings.HasSuffix(a.File, ".toml"):
			if want := "[mcp_servers.cert-doctor]\ncommand = \"C:\\\\Program Files\\\\Cert Doctor\\\\certdoctor.exe\"\nargs = [\"mcp\"]"; text != want {
				t.Errorf("%s: %q, want %q", a.ID, text, want)
			}
		default:
			var file struct {
				Servers map[string]entry `json:"mcpServers"`
			}
			if err := json.Unmarshal([]byte(text), &file); err != nil {
				t.Errorf("%s: %v in %s", a.ID, err, text)
			}
			if s := file.Servers[ServerName]; s.Command != program || !slices.Equal(s.Args, []string{Command}) {
				t.Errorf("%s starts %+v", a.ID, s)
			}
		}
		if !strings.Contains(a.HowTo(), a.File) || a.ID != Other && !strings.Contains(a.HowTo(), a.Name) {
			t.Errorf("%s: the instruction names neither the file nor the app: %s", a.ID, a.HowTo())
		}
	}
	code, _ := AppByID(claudeCode)
	if line, _ := code.Setup("/opt/certdoctor", false, quote); !strings.Contains(line, ` -- "/opt/certdoctor" mcp`) {
		t.Errorf("the line outside Windows: %s", line)
	}
	if line, ok := code.Setup(`C:\100%\certdoctor.exe`, true, quote); ok || line != "" {
		t.Errorf("a path no shell takes safely gave the line %q", line)
	}
	if _, known := AppByID("nobody"); known {
		t.Error("an app that is not on the list was found")
	}
	if got := tomlString("a\x7f\"b"); got != `"a\`+`u007F\"b"` {
		t.Errorf("a TOML string came as %s", got)
	}
}

// FuzzPattern holds the list to one reading of a host: whatever ReadPattern
// takes, it takes again unchanged, and the host it names is on a list of it.
func FuzzPattern(f *testing.F) {
	for _, seed := range []string{"example.com", "*.example.com", "10.0.0.5", "[::1]", "za\u017c.example", "*.1", "a:1", "\x00", "xn--a", "*"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		pattern, err := ReadPattern(typed)
		if err != nil {
			return
		}
		if again, err := ReadPattern(pattern); err != nil || again != pattern {
			t.Fatalf("%q was read as %q, and that as %q, %v", typed, pattern, again, err)
		}
		p := Permission{Read: true, Hosts: []string{pattern}}
		host := strings.Replace(pattern, "*", "a", 1)
		if !p.Allows(host) {
			t.Fatalf("%q is not on a list of %q", host, pattern)
		}
		// The last label of a stranger is one letter longer than the pattern's own,
		// so it is a stranger to every pattern, *.example included.
		stranger := "a." + host + "." + host[strings.LastIndex(host, ".")+1:] + "x"
		if p.Allows(stranger) || p.Allows("a."+host+"x") || p.Allows("x"+strings.TrimPrefix(pattern, "*.")) && !strings.HasPrefix(pattern, "*") {
			t.Fatalf("a host that is not %q got through", pattern)
		}
		content, err := p.Written()
		if err != nil {
			t.Fatal(err)
		}
		if back, err := Parse(content); err != nil || !slices.Equal(back.Hosts, p.Hosts) {
			t.Fatalf("%q came back as %+v, %v", pattern, back, err)
		}
	})
}

// FuzzPermissionFile holds the reading of the file to any content at all: it is
// read as a permission this program would write itself, or it allows nothing.
func FuzzPermissionFile(f *testing.F) {
	f.Add([]byte(`{"schema":1,"read":true,"diagnose":true,"hosts":["*.example.com"],"redact":false,"folder":""}`))
	f.Add([]byte(`{"schema":1,"diagnose":true}`))
	f.Add([]byte(`{"schema":1,"hosts":null}`))
	f.Add([]byte("\xef\xbb\xbf{}"))
	f.Fuzz(func(t *testing.T, content []byte) {
		p, err := Parse(content)
		if err != nil {
			if !reflect.DeepEqual(p, Permission{}) {
				t.Fatalf("a file that cannot be used allowed %+v", p)
			}
			return
		}
		if p.Diagnose && !p.Read {
			t.Fatalf("diagnosing without reading: %+v", p)
		}
		written, err := p.Written()
		if err != nil {
			t.Fatal(err)
		}
		if back, err := Parse(written); err != nil || !reflect.DeepEqual(back, p) {
			t.Fatalf("%+v came back as %+v, %v", p, back, err)
		}
	})
}

// TestEachSwitchMovesOnlyWhatItSays: what one switch takes along is in one
// place, and the two that only narrow a diagnosis outlive both.
func TestEachSwitchMovesOnlyWhatItSays(t *testing.T) {
	narrow := Permission{Hosts: []string{"a.test"}, Redact: true}
	all := Permission{Read: true, Diagnose: true, Folder: "/f", Hosts: narrow.Hosts, Redact: true}
	for name, c := range map[string]struct{ got, want Permission }{
		"reading on":        {narrow.Reading(true), Permission{Read: true, Hosts: narrow.Hosts, Redact: true}},
		"reading off":       {all.Reading(false), narrow},
		"diagnosing on":     {narrow.Diagnosing(true), Permission{Read: true, Diagnose: true, Hosts: narrow.Hosts, Redact: true}},
		"diagnosing off":    {all.Diagnosing(false), Permission{Read: true, Folder: "/f", Hosts: narrow.Hosts, Redact: true}},
		"a folder opened":   {narrow.Saving("/f"), Permission{Read: true, Folder: "/f", Hosts: narrow.Hosts, Redact: true}},
		"the folder closed": {all.Saving(""), Permission{Read: true, Diagnose: true, Hosts: narrow.Hosts, Redact: true}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s gives %+v, want %+v", name, c.got, c.want)
		}
	}
}

// TestAListOfHostsIsReadWhole or not at all, naming the one in the way.
func TestAListOfHostsIsReadWhole(t *testing.T) {
	if hosts, err := ReadPatterns(" Shop.example.com ,*.example.com,10.0.0.1"); err != nil || !slices.Equal(hosts, []string{"shop.example.com", "*.example.com", "10.0.0.1"}) {
		t.Errorf("read as %q, %v", hosts, err)
	}
	for _, typed := range []string{"", "a.test,", "a.test, https://b.test"} {
		if hosts, err := ReadPatterns(typed); err == nil || hosts != nil {
			t.Errorf("%q was read as %q", typed, hosts)
		}
	}
	if _, err := ReadPatterns("a.test,b.test:8443"); err == nil || !strings.Contains(err.Error(), `"b.test:8443"`) {
		t.Errorf("the one in the way is not named: %v", err)
	}
}

// TestEveryWayAnAppTakesAServerIsUsed and said in words of its own.
func TestEveryWayAnAppTakesAServerIsUsed(t *testing.T) {
	said := map[Way]string{}
	for _, app := range Apps() {
		said[app.Way()] = app.HowTo()
		if !slices.Equal(app.SetupArgs(), []string{"mcp", "config", app.ID}) {
			t.Errorf("%s is asked for with %q", app.ID, app.SetupArgs())
		}
	}
	for _, way := range []Way{RunIt, EditInApp, AddToFile, AddToEnd, FillIn} {
		if said[way] == "" {
			t.Errorf("no app takes a server the way %q", way)
		}
	}
	sentences := map[string]bool{}
	for _, sentence := range said {
		sentences[sentence] = true
	}
	if len(said) != 5 || len(sentences) != 5 {
		t.Errorf("the ways are said as %q", said)
	}
}
