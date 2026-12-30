package document

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// withPrograms is the saved report of example.com with these program rows in
// its proxy layer, written into the document as certdoctor writes them.
func withPrograms(t *testing.T, rows ...string) Report {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(exampleDocument, &document); err != nil {
		t.Fatal(err)
	}
	for _, l := range document["layers"].([]any) {
		layer := l.(map[string]any)
		if layer["id"] != "L2" {
			continue
		}
		findings := layer["findings"].([]any)
		for _, row := range rows {
			// A row stands on a copy of the finding before it, so every key a
			// finding has is there.
			finding := map[string]any{}
			for key, value := range findings[0].(map[string]any) {
				finding[key] = value
			}
			finding["kind"], finding["proxy_stack"] = "program_route", nil
			var body map[string]any
			if err := json.Unmarshal([]byte(row), &body); err != nil {
				t.Fatalf("%v in %s", err, row)
			}
			finding["program_route"] = body
			findings = append(findings, finding)
		}
		layer["findings"] = findings
	}
	written, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Decode(written)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const (
	pastRow = `{"program": "git", "path": "/usr/bin/git", "route": "direct", "decided_by": "nothing", "setting": null,
		"setting_file": null, "proxy": null, "goes_past": {"named_by": "environment", "variable": "HTTPS_PROXY",
		"server": {"protocol": null, "scheme": "http", "address": "proxy.example:8080", "carried_credentials": false}},
		"detail": null, "caveats": ["a note"], "fix": {"command": "git config --global http.proxy http://proxy.example:8080",
		"placeholders": [], "requires_elevation": true, "elevation": "a reason", "caveat": "what it reaches"}}`
	throughRow = `{"program": "npm", "path": "/usr/bin/npm", "route": "proxy", "decided_by": "own_settings",
		"setting": "https-proxy", "setting_file": "/home/jdoe/.npmrc", "proxy": {"protocol": null, "scheme": "http",
		"address": "own.example:3128", "carried_credentials": false}, "goes_past": null, "detail": null, "caveats": [], "fix": null}`
	directRow = `{"program": "curl", "path": "/usr/bin/curl", "route": "direct", "decided_by": "environment",
		"setting": "NO_PROXY", "setting_file": null, "proxy": null, "goes_past": null, "detail": null, "caveats": [], "fix": null}`
	unknownRow = `{"program": "java", "path": "/usr/bin/java", "route": "undetermined", "decided_by": null, "setting": null,
		"setting_file": null, "proxy": null, "goes_past": null, "detail": "nobody said", "caveats": [], "fix": null}`
)

// TestAProgramsRowIsReadWhole: the four ways, with everything the window shows
// of each, and none of the rows is left among the other findings of the layer.
func TestAProgramsRowIsReadWhole(t *testing.T) {
	plain := withPrograms(t)
	r := withPrograms(t, pastRow, throughRow, directRow, unknownRow)
	want := []Program{
		{Name: "git", Way: WayPast, DecidedBy: ByNothing, Proxy: "proxy.example:8080", NamedBy: ByEnvironment, Variable: "HTTPS_PROXY",
			Command: "git config --global http.proxy http://proxy.example:8080", Caveat: "what it reaches", NeedsAdmin: true,
			Elevation: "a reason", Notes: []string{"a note"}},
		{Name: "npm", Way: WayProxy, DecidedBy: ByOwnSettings, Setting: "https-proxy", File: "/home/jdoe/.npmrc",
			Proxy: "own.example:3128", Notes: []string{}},
		{Name: "curl", Way: WayDirect, DecidedBy: ByEnvironment, Setting: "NO_PROXY", Notes: []string{}},
		{Name: "java", Way: WayUnknown, Why: "nobody said", Notes: []string{}},
	}
	if got := r.Layers[2].Programs; !reflect.DeepEqual(got, want) {
		t.Errorf("read as\n%+v\nwant\n%+v", got, want)
	}
	if got, was := len(r.Layers[2].Findings), len(plain.Layers[2].Findings); got != was {
		t.Errorf("the layer has %d other findings and had %d", got, was)
	}
}

// TestProgramsAreGroupedByEverythingTheWindowShows, the ones with something to
// do first.
func TestProgramsAreGroupedByEverythingTheWindowShows(t *testing.T) {
	past := Program{Way: WayPast, Proxy: "p.example:1", DecidedBy: ByNothing, NamedBy: BySystemSettings, Command: "setx HTTPS_PROXY http://p.example:1"}
	named := func(name string, p Program) Program { p.Name = name; return p }
	direct, through := Program{Way: WayDirect, DecidedBy: ByNothing}, Program{Way: WayProxy, Proxy: "p.example:1", DecidedBy: BySystemSettings}
	ownCommand := past
	ownCommand.Command = "git config --global http.proxy http://p.example:1"

	groups := Groups([]Program{named("npm", direct), named("pwsh", through), named("curl", past), named("git", ownCommand),
		named("python", past), named("yarn", direct), named("java", Program{Way: WayUnknown, Why: "why"})})
	var got []string
	for _, g := range groups {
		got = append(got, strings.Join(g.Names, "+"))
	}
	if want := "curl+python git java pwsh npm+yarn"; strings.Join(got, " ") != want {
		t.Errorf("grouped as %q, want %q", strings.Join(got, " "), want)
	}
	if len(Groups(nil)) != 0 {
		t.Error("no program came out as a group")
	}
}

// TestOnlyAnotherWayOfAProgramIsAChange: which way it goes and through which
// proxy, and never the words beside it.
func TestOnlyAnotherWayOfAProgramIsAChange(t *testing.T) {
	past := Program{Name: "git", Way: WayPast, Proxy: "p.example:1", Command: "setx HTTPS_PROXY http://p.example:1"}
	through := Program{Name: "git", Way: WayProxy, Proxy: "p.example:1"}
	elsewhere := Program{Name: "git", Way: WayProxy, Proxy: "q.example:1"}
	reworded := through
	reworded.DecidedBy, reworded.Notes = ByEnvironment, []string{"another note"}
	unknown := Program{Name: "git", Way: WayUnknown, Why: "why"}
	still := Program{Name: "curl", Way: WayDirect}
	run := func(programs ...Program) Report {
		return Report{Verdict: Verdict{Status: Warn}, Layers: []Layer{{ID: "L2", Status: Warn, Programs: append(programs, still)}}}
	}
	for _, c := range []struct {
		label    string
		was, is  Report
		want     []ProgramChange
		through  int
		variable VariableCommand
	}{
		{"the command worked", run(past), run(through), []ProgramChange{{Name: "git", Was: past, Is: through}}, 1, NoVariable},
		{"the command did not", run(past), run(past), nil, 0, ForAccount},
		{"another proxy", run(through), run(elsewhere), []ProgramChange{{Name: "git", Was: through, Is: elsewhere}}, 0, NoVariable},
		{"the same proxy from another place", run(through), run(reworded), nil, 0, NoVariable},
		{"installed since", run(), run(past), []ProgramChange{{Name: "git", Is: past, New: true}}, 0, NoVariable},
		{"installed since, and not told", run(), run(unknown), nil, 0, NoVariable},
		{"gone since", run(through), run(), []ProgramChange{{Name: "git", Was: through, Gone: true}}, 0, NoVariable},
		{"gone since, and not told before", run(unknown), run(), nil, 0, NoVariable},
		{"a run that asked about none", Report{Verdict: Verdict{Status: Warn}, Layers: []Layer{{ID: "L2", Status: Warn}}}, run(past), nil, 0, NoVariable},
	} {
		got := Compare(c.was, c.is)
		if !reflect.DeepEqual(got.Programs, c.want) || got.Through() != c.through || got.Variable != c.variable || got.Count() != len(c.want) {
			t.Errorf("%s: %+v, through %d, variable %d, counted %d", c.label, got.Programs, got.Through(), got.Variable, got.Count())
		}
	}
}
