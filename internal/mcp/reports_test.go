package mcp

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/document"
)

// all reads a part of a report page by page until there is none left.
func (s *served) all(in object) (rows []any, note string) {
	s.Helper()
	for range 1000 {
		page := s.must("read_report", in)
		rows = append(rows, page["rows"].([]any)...)
		note, _ = page["note"].(string)
		next, more := page["next_from"]
		if !more {
			if page["all"] != float64(len(rows)) {
				s.Errorf("%v: %d rows in all pages and %v said", in, len(rows), page["all"])
			}
			return rows, note
		}
		in["from"] = next
	}
	s.Fatalf("%v never ends", in)
	return nil, ""
}

// TestEveryPartOfEveryReportIsReadWhole goes through all there is to read, and
// holds the counts to the document.
func TestEveryPartOfEveryReportIsReadWhole(t *testing.T) {
	for _, name := range []string{"example-com", "untrusted-root", "wrong-host"} {
		s := serve(t, everything)
		raw := report(t, name)
		s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: raw} }
		s.must("diagnose", sample["diagnose"])
		r, err := document.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		chain, stores := 0, 0
		for _, l := range r.Layers {
			rows, note := s.all(object{"report": "r1", "part": "layer", "layer": l.ID})
			want := len(l.Findings)
			if len(l.NotSet) > 0 {
				want++
			}
			if len(rows) != want || !strings.HasPrefix(note, l.ID+" "+l.Name+" is "+string(l.Status)+".") {
				t.Errorf("%s: %s has %d rows, want %d, under %q", name, l.ID, len(rows), want, note)
			}
			stores += len(l.Stores)
			for _, f := range l.Findings {
				if f.Handshake != nil {
					chain += len(f.Handshake.Chain)
				}
			}
		}
		if rows, _ := s.all(object{"report": "r1", "part": "stores"}); len(rows) != stores {
			t.Errorf("%s: %d stores, want %d", name, len(rows), stores)
		}
		if rows, note := s.all(object{"report": "r1", "part": "certificates"}); len(rows) != chain || !strings.HasPrefix(note, "The first is the server's own") {
			t.Errorf("%s: %d certificates, want %d, under %q", name, len(rows), chain, note)
		}
		if rows, _ := s.all(object{"report": "r1", "part": "notes"}); len(rows) != len(r.Notes) {
			t.Errorf("%s: %d notes, want %d", name, len(rows), len(r.Notes))
		}
	}
}

// TestTheCommandsAreTheReportsOwn compares them, letter for letter, with what
// the window offers to copy, and holds what a person has to know beside each.
func TestTheCommandsAreTheReportsOwn(t *testing.T) {
	s := serve(t, everything)
	for i, c := range []struct {
		name string
		says []string
	}{
		{"untrusted-root", []string{"let them run them", "<certificate.pem> first"}},
		// Here another store holds the authority, so there is one to save.
		{"example-com", []string{"let them run them", "<certificate.pem> first", "save_certificate"}},
	} {
		s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, c.name)} }
		summary := s.must("diagnose", sample["diagnose"])
		s.holdsCommands(fmt.Sprintf("r%d", i+1), summary["commands"], c.says)
	}
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "wrong-host")} }
	s.must("diagnose", sample["diagnose"])
	if rows, note := s.all(object{"report": "r3", "part": "commands"}); len(rows) != 0 || !strings.Contains(note, "no command") {
		t.Errorf("a report with nothing to repair answers %v, %q", rows, note)
	}
}

// holdsCommands compares the commands of a kept report with the document's.
func (s *served) holdsCommands(id string, counted any, words []string) {
	s.Helper()
	k, err := (&call{session: s.session, allowed: everything}).report(id)
	if err != nil {
		s.Fatal(err)
	}
	r, err := document.Decode(k.raw)
	if err != nil {
		s.Fatal(err)
	}
	want := map[string]bool{}
	for _, l := range r.Layers {
		run := l.ToRun()
		for _, line := range run.Yours.Lines {
			want[line] = false
		}
		for _, line := range run.Admin.Lines {
			want[line] = true
		}
	}
	rows, note := s.all(object{"report": id, "part": "commands"})
	if len(rows) != len(want) || counted != float64(len(want)) || len(want) == 0 {
		s.Fatalf("%d commands, the summary says %v and the report has %d", len(rows), counted, len(want))
	}
	for _, row := range rows {
		row := row.(object)
		admin, known := want[row["command"].(string)]
		if !known || row["needs_administrator"] != admin || !strings.HasPrefix(row["for"].(string), "so that ") || !strings.HasSuffix(row["for"].(string), " trusts the server") {
			s.Errorf("the row %v is not one of the report's", row)
		}
	}
	for _, says := range words {
		if !strings.Contains(note, says) {
			s.Errorf("the note %q does not say %q", note, says)
		}
	}
}

// TestTheProgramsAreReadWithTheirWay needs a report with programs in it, which
// the three kept ones are from before.
func TestTheProgramsAreReadWithTheirWay(t *testing.T) {
	r := document.Report{Layers: []document.Layer{{ID: "L2", Name: "Proxy", Status: document.Warn, Programs: []document.Program{
		{Name: "git", Way: document.WayProxy, Proxy: "p:1", DecidedBy: "variable", Setting: "HTTPS_PROXY"},
		{Name: "curl", Way: document.WayProxy, Proxy: "p:1", DecidedBy: "variable", Setting: "HTTPS_PROXY"},
		{Name: "npm", Way: document.WayPast, Proxy: "p:1", DecidedBy: "file", File: "/home/bob/.npmrc", Command: "npm config set proxy http://p:1", Caveat: "for this account"},
		{Name: "java", Way: document.WayUnknown, Why: "its settings were not found"},
		{Name: "node", Way: document.WayDirect},
	}}}}
	rows := programRows(r, readInput{})
	var goes []string
	for _, row := range rows {
		p := row.(ProgramRow)
		goes = append(goes, strings.Join(p.Programs, "+")+": "+p.Goes)
	}
	slices.Sort(goes)
	want := []string{"git+curl: through the proxy p:1", "java: not established", "node: straight to the server", "npm: straight to the server, past the proxy p:1"}
	if !slices.Equal(goes, want) {
		t.Errorf("the programs go %q, want %q", goes, want)
	}
	if only := programRows(r, readInput{Program: "CURL"}); len(only) != 1 {
		t.Errorf("asked for curl alone, %d rows came", len(only))
	}
	commands, _ := commandRows(r)
	if len(commands) != 1 || commands[0].(CommandRow).For != "so that npm goes through the proxy" || commands[0].(CommandRow).Notes[0] != "for this account" {
		t.Errorf("the commands are %v", commands)
	}
}

// TestTheStoresCanBeAskedForInPart filters by program and by answer.
func TestTheStoresCanBeAskedForInPart(t *testing.T) {
	s := serve(t, everything)
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "example-com")} }
	s.must("diagnose", sample["diagnose"])
	total := 0
	for _, trust := range []string{"yes", "no", "not assessed", "checks no certificate"} {
		rows, _ := s.all(object{"report": "r1", "part": "stores", "trust": trust})
		for _, row := range rows {
			if row.(object)["trusts"] != trust {
				t.Errorf("asked for %q and got %v", trust, row)
			}
		}
		total += len(rows)
	}
	if every, _ := s.all(object{"report": "r1", "part": "stores"}); len(every) != total {
		t.Errorf("the four answers have %d stores together and the report %d", total, len(every))
	}
	rows, _ := s.all(object{"report": "r1", "part": "stores", "program": "JAVA"})
	if len(rows) == 0 || slices.ContainsFunc(rows, func(row any) bool { return row.(object)["program"] != "java" }) {
		t.Errorf("asked for java and got %v", rows)
	}
	s.refused("read_report", object{"report": "r1", "part": "layer"}, "needs a layer")
	s.refused("read_report", object{"report": "r1", "part": "stores", "from": 500}, "cannot be 500")
	s.refused("read_report", object{"report": "r1", "part": "everything"}, "takes one of: summary, layer")
}

// TestPagesHoldEveryRowOnce is the paging for rows of any size, one larger than
// a page among them.
func TestPagesHoldEveryRowOnce(t *testing.T) {
	err := quick.Check(func(sizes []uint16) bool {
		rows := make([]any, len(sizes))
		for i, n := range sizes {
			rows[i] = NoteRow{Layer: fmt.Sprint(i), Says: strings.Repeat("x", int(n)%(2*pageBytes))}
		}
		var got []any
		for from := 0; ; {
			p, err := pageOf(rows, readInput{From: from}, "")
			if err != nil || p.All != len(rows) || len(rows) > 0 && len(p.Rows) == 0 {
				return false
			}
			size := 0
			for _, row := range p.Rows {
				size += len(row.(NoteRow).Says)
			}
			if len(p.Rows) > 1 && size > pageBytes {
				return false
			}
			if got = append(got, p.Rows...); p.NextFrom == 0 {
				return slices.Equal(got, rows)
			}
			from = p.NextFrom
		}
	}, nil)
	if err != nil {
		t.Error(err)
	}
}

// TestALongTextIsCutAndSaysSo, by characters and never through one.
func TestALongTextIsCutAndSaysSo(t *testing.T) {
	letter := string(rune(0x17c)) // two bytes, so a cut by bytes would show
	for text, want := range map[string]string{
		"short":                               "short",
		strings.Repeat(letter, longestText):   strings.Repeat(letter, longestText),
		strings.Repeat(letter, longestText+1): strings.Repeat(letter, longestText) + "...",
	} {
		if got := cut(text); got != want {
			t.Errorf("%d characters came back as %d", len([]rune(text)), len([]rune(got)))
		}
	}
	if got := short(slices.Repeat([]string{"a"}, mostOfAList+3)); len(got) != mostOfAList+1 || got[mostOfAList] != "and 3 more" {
		t.Errorf("a long list ends in %q", got[len(got)-1])
	}
}

// TestAReportWithNamesIsNotReadOnceTheyAreMasked: the person may turn masking on
// while a server holds reports from before.
func TestAReportWithNamesIsNotReadOnceTheyAreMasked(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", sample["diagnose"])
	p := everything
	p.Redact = true
	s.allow(p)
	for _, tool := range []string{"read_report", "compare_reports", "write_ticket", "check_again", "save_report", "save_certificate"} {
		s.refused(tool, sample[tool], "holds host names and paths")
	}
	if listed := s.must("list_reports", nil); len(listed["reports"].([]any)) != 0 || !strings.Contains(listed["more"].(string), "1 more hold host names") {
		t.Errorf("the list is %v", listed)
	}
	if got := s.must("diagnose", sample["diagnose"]); got["report"] != "r2" || got["masked"] != true {
		t.Errorf("a masked report came back as %v", got)
	}
	s.must("read_report", object{"report": "r2"})
}

// TestReportsOfTwoAddressesAreComparedWithAWarning, because then the difference
// may be the addresses.
func TestReportsOfTwoAddressesAreComparedWithAWarning(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", sample["diagnose"])
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "example-com")} }
	s.must("diagnose", sample["diagnose"])
	got := s.must("compare_reports", object{"earlier": "r1", "later": "r2"})
	if got["nothing_changed"] != false || !strings.HasPrefix(got["note"].(string), "The two reports are about different addresses") {
		t.Errorf("the comparison is %v", got)
	}
	if same := s.must("compare_reports", object{"earlier": "r2", "later": "r2"}); same["nothing_changed"] != true || same["note"] != nil {
		t.Errorf("a report compared with itself is %v", same)
	}
	s.refused("compare_reports", object{"earlier": "r1", "later": "r5"}, `"r5"`)
	s.refused("compare_reports", object{"earlier": "r5", "later": "r1"}, `"r5"`)
}

// TestMaskedReportsAreToldApart: every masked report calls its own host
// [host-1], so the host the assistant asked about stands beside it, and two of
// them are not compared as if they were about one address.
func TestMaskedReportsAreToldApart(t *testing.T) {
	p := everything
	p.Redact = true
	s := serve(t, p)
	many := s.must("diagnose_many", object{"addresses": []any{"https://a.example.com/", "https://jdoe:secret@b.example.com:8443/path"}})
	for i, host := range []string{"a.example.com", "b.example.com"} {
		if got := many["reports"].([]any)[i].(object); got["asked_about"] != host {
			t.Errorf("report %d is %v, want it to name %s", i, got, host)
		}
		if got := s.must("read_report", object{"report": fmt.Sprintf("r%d", i+1), "part": "summary"}); got["asked_about"] != host {
			t.Errorf("the summary of report %d names %v", i, got["asked_about"])
		}
	}
	if got := s.must("compare_reports", object{"earlier": "r1", "later": "r2"}); !strings.HasPrefix(got["note"].(string), "The two reports are about different addresses") {
		t.Errorf("two hosts under one label are compared as %v", got)
	}
	s.files["a.json"] = "a masked report"
	answers, masked := s.answers, s.runs()[0]
	s.answers = func(ctx context.Context, _ ranWith) child.Process {
		return child.Process{Out: answers(ctx, masked).Out}
	}
	s.must("open_report", sample["open_report"])
	if got := s.must("compare_reports", object{"earlier": "r1", "later": "r3"}); !strings.Contains(got["note"].(string), "cannot be told") {
		t.Errorf("a masked report from a file is compared as %v", got)
	}

	s = serve(t, everything)
	if got := s.must("diagnose", sample["diagnose"]); got["asked_about"] != nil {
		t.Errorf("a report that names its host names it twice: %v", got)
	}
}

// TestWhatIsNewAndGoneIsSaidOnce holds the words of a change.
func TestWhatIsNewAndGoneIsSaidOnce(t *testing.T) {
	for _, c := range []struct {
		isNew, gone bool
		want        string
	}{
		{false, false, `{"what":"git","was":"no","is":"yes"}`},
		{true, false, `{"what":"git","is":"yes"}`},
		{false, true, `{"what":"git","was":"no"}`},
	} {
		got, err := json.Marshal(changed("git", "no", "yes", c.isNew, c.gone))
		if err != nil || string(got) != c.want {
			t.Errorf("new %v, gone %v: %s, want %s", c.isNew, c.gone, got, c.want)
		}
	}
}

// finding puts one more finding into a layer of a report, on a copy of the one
// before it, so every key a finding has is there.
func finding(layerID, kind string, body object) func(d object) {
	return func(d object) {
		for _, l := range d["layers"].([]any) {
			l := l.(object)
			if l["id"] != layerID {
				continue
			}
			list := l["findings"].([]any)
			one := maps.Clone(list[0].(object))
			delete(one, one["kind"].(string))
			one["kind"], one["summary"], one[kind] = kind, "a planted "+kind, body
			l["findings"] = append(list, one)
		}
	}
}

// route is the row of one program in the proxy layer.
func route(name, way string, more object) func(d object) {
	body := object{"program": name, "path": "/usr/bin/" + name, "route": way, "decided_by": "nothing", "setting": nil, "setting_file": nil,
		"proxy": nil, "goes_past": nil, "detail": nil, "caveats": []any{}, "fix": nil}
	maps.Copy(body, more)
	return finding("L2", "program_route", body)
}

// aProxy is a report of a computer with a proxy, which git goes past and curl
// goes through.
func aProxy(t *testing.T, more ...func(d object)) []byte {
	server := object{"protocol": nil, "scheme": "http", "address": "proxy.example:8080", "carried_credentials": false}
	return report(t, "example-com", append([]func(d object){
		route("git", "direct", object{"goes_past": object{"named_by": "environment", "variable": "HTTPS_PROXY", "server": server},
			"fix": object{"command": "git config --global http.proxy http://proxy.example:8080", "placeholders": []any{}, "requires_elevation": false, "elevation": nil, "caveat": "it reaches every repository"}}),
		route("curl", "proxy", object{"proxy": server, "decided_by": "environment", "setting": "HTTPS_PROXY"}),
		route("java", "undetermined", object{"decided_by": nil, "detail": "nobody said"}),
		finding("L2", "proxy_stack", object{"selected": object{"address": "proxy.example:8080"}, "bypass_rules": []any{object{"rule": "curl", "bypasses": true}, object{"rule": "dotnet", "bypasses": false}}, "caveats": []any{"a note"}}),
		finding("L2", "pac_script", object{"selected": object{"kind": "PROXY", "endpoint": "proxy.example:3128"}, "asked": []any{"intranet.example"}, "caveats": []any{}}),
		finding("L2", "proxy_challenge", object{"endpoint": "proxy.example:8080", "asked": true, "schemes": []any{object{"scheme": "Negotiate", "realm": "x"}}, "caveats": []any{}}),
		finding("L5", "signing_authority", object{"issuer": "CN=mitmproxy", "leaf_fingerprint_sha256": "ff", "trusting_stores": []any{}, "refusing_stores": []any{"git x"}, "caveat": "n",
			"inspection": object{"product": "mitmproxy", "matched_attribute": "CN"}}),
	}, more...)...)
}

// TestWhatAReportSaysAboutAProxyIsAllThere: a computer behind a proxy is the
// one this program is asked about most, and none of the saved samples has one.
func TestWhatAReportSaysAboutAProxyIsAllThere(t *testing.T) {
	s := serve(t, everything)
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: aProxy(t)} }
	summary := s.must("diagnose", sample["diagnose"])
	if past := summary["past_the_proxy"]; !reflect.DeepEqual(past, []any{"git"}) {
		t.Errorf("the summary says %v goes past the proxy", past)
	}
	rows, _ := s.all(object{"report": "r1", "part": "programs"})
	ways := map[string]string{}
	for _, row := range rows {
		ways[row.(object)["programs"].([]any)[0].(string)] = row.(object)["goes"].(string)
	}
	if want := map[string]string{"git": "straight to the server, past the proxy proxy.example:8080", "curl": "through the proxy proxy.example:8080", "java": "not established"}; !maps.Equal(ways, want) {
		t.Errorf("the programs go %v, want %v", ways, want)
	}
	if rows, _ := s.all(object{"report": "r1", "part": "programs", "program": "CURL"}); len(rows) != 1 {
		t.Errorf("asked for curl, %d rows came", len(rows))
	}
	rows, _ = s.all(object{"report": "r1", "part": "commands"})
	first := rows[0].(object)
	if first["command"] != "git config --global http.proxy http://proxy.example:8080" || first["for"] != "so that git goes through the proxy" || summary["commands"] != float64(len(rows)) {
		t.Errorf("the command for git is %v, and the summary counts %v of %d", first, summary["commands"], len(rows))
	}
	_, note := s.all(object{"report": "r1", "part": "layer", "layer": "L2"})
	if !strings.Contains(note, "Its 3 programs are in the part programs.") {
		t.Errorf("L2 does not say where its programs are: %q", note)
	}
	var evidence []object
	for _, id := range []string{"L2", "L5"} {
		rows, _ := s.all(object{"report": "r1", "part": "layer", "layer": id})
		for _, row := range rows {
			if e, ok := row.(object)["evidence"].(object); ok && strings.HasPrefix(row.(object)["says"].(string), "a planted") {
				evidence = append(evidence, e)
			}
		}
	}
	want := []object{
		{"proxy": "proxy.example:8080", "goes_past_it_by_the_rules_of": object{"curl": true, "dotnet": false}},
		{"script_answers": "PROXY proxy.example:3128", "names_the_script_looked_up": []any{"intranet.example"}},
		{"proxy": "proxy.example:8080", "sign_in_offered": []any{"Negotiate"}},
		{"issuer": "CN=mitmproxy", "not_held_by": []any{"git x"}, "inspection_product": "mitmproxy", "named_in": "CN"},
	}
	if !reflect.DeepEqual(evidence, want) {
		t.Errorf("the evidence is\n%v\nwant\n%v", evidence, want)
	}
}

// TestADifferenceIsNamed compares two runs with another way through the proxy,
// another verdict and a program that is gone.
func TestADifferenceIsNamed(t *testing.T) {
	s := serve(t, everything)
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: aProxy(t)} }
	s.must("diagnose", sample["diagnose"])
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Out: report(t, "untrusted-root", func(d object) {
			d["run"].(object)["target"] = "https://example.com"
			route("git", "direct", nil)(d)
		})}
	}
	s.must("diagnose", sample["diagnose"])
	got := s.must("compare_reports", object{"earlier": "r1", "later": "r2"})
	programs := got["programs"].([]any)
	if len(programs) != 2 || !slices.ContainsFunc(programs, func(p any) bool {
		return p.(object)["what"] == "git" && p.(object)["was"] == "straight to the server, past the proxy proxy.example:8080" && p.(object)["is"] == "straight to the server"
	}) || !slices.ContainsFunc(programs, func(p any) bool { return p.(object)["what"] == "curl" && p.(object)["is"] == nil }) {
		t.Errorf("the programs changed as %v", programs)
	}
	if got["nothing_changed"] != false || len(got["trust_stores"].([]any)) == 0 || got["server_certificate"] == nil {
		t.Errorf("the difference is %v", got)
	}
}

// TestACommandIsWholeOrNotThere, and one out of a file is said to be from it.
func TestACommandIsWholeOrNotThere(t *testing.T) {
	s := serve(t, everything)
	s.files["theirs.json"] = "x"
	long := "git config " + strings.Repeat("a", longestText+50)
	planted := func(command string) {
		s.answers = func(context.Context, ranWith) child.Process {
			return child.Process{Out: report(t, "wrong-host", route("git", "direct", object{
				"fix": object{"command": command, "placeholders": []any{}, "requires_elevation": false, "elevation": nil, "caveat": nil}}))}
		}
	}
	planted(long)
	s.must("diagnose", sample["diagnose"])
	rows, note := s.all(object{"report": "r1", "part": "commands"})
	if rows[0].(object)["command"] != long || strings.Contains(note, "theirs.json") {
		t.Errorf("a long command came as %v under %q", rows, note)
	}
	planted(long + strings.Repeat("b", longestCommand))
	s.must("open_report", object{"file": "theirs.json"})
	rows, note = s.all(object{"report": "r2", "part": "commands"})
	if says := rows[0].(object)["command"].(string); strings.Contains(says, "git config") || !strings.Contains(note, "theirs.json, so they are for the computer that report was made on") {
		t.Errorf("a command no terminal takes came as %q under %q", says, note)
	}
}
