package mcp

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// TestAFileNameIsANameAndNothingElse is the table of what an assistant may call
// a file.
func TestAFileNameIsANameAndNothingElse(t *testing.T) {
	for _, name := range []string{"a", "report.html", "shop 2026-12-29.html", "a_b-c.d.json", "COM10.txt", "console.md", "COM.md", "LPT", "0", strings.Repeat("a", longestName)} {
		if !isFileName(name) {
			t.Errorf("%q was refused", name)
		}
	}
	for _, name := range []string{"", ".", "..", "../a", "a/b", `a\b`, "/a", "C:a", "a:b", "a.", "a ", " a", ".a", "-a", "a\x00", "a\n", "a*", "a?", `a"b`, "a'b", "a%b", "a$b",
		"CON", "con.txt", "NUL", "nul.tar.gz", "AUX .txt", "PRN", "COM1", "com9.md", "LPT0", "lpt3.x", string(rune(0x17c)) + ".md", strings.Repeat("a", longestName+1)} {
		if isFileName(name) {
			t.Errorf("%q was taken", name)
		}
	}
}

// FuzzFileName holds what a name that is taken can be: one step into a folder,
// on every system.
func FuzzFileName(f *testing.F) {
	for _, seed := range []string{"a.html", "../x", "CON", "a b", ".x", "C:x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if !isFileName(name) {
			return
		}
		if filepath.Base(name) != name || path.Base(name) != name || !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\:*?\"<>|%$`'\x00\r\n") {
			t.Errorf("%q was taken for a plain name", name)
		}
		if ended, err := withEnding(name, ".html"); err == nil && (!strings.HasSuffix(strings.ToLower(ended), ".html") || !strings.HasPrefix(ended, name)) {
			t.Errorf("%q became %q", name, ended)
		}
	})
}

// TestAReportIsSavedInEveryFormatAndOverNothing, from the very bytes the command
// line wrote.
func TestAReportIsSavedInEveryFormatAndOverNothing(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", sample["diagnose"])
	raw := string(s.reports.list()[0].raw)
	s.answers = func(_ context.Context, r ranWith) child.Process {
		return child.Process{Out: []byte("page of " + r.args[1])}
	}
	for format, file := range map[string]string{"": "a.html", "html": "b.html", "md": "c.md", "ticket": "d.md", "terminal": "e.txt", "json": "f.json"} {
		in := object{"report": "r1", "file": strings.TrimSuffix(file, path.Ext(file))}
		word := "html"
		if format != "" {
			in["format"], word = format, format
		}
		before := len(s.runs())
		got := s.must("save_report", in)
		if got["file"] != file || got["path"] != folder+"/"+file || !strings.Contains(got["note"].(string), "host names") {
			t.Errorf("%s: saved as %v", word, got)
		}
		if format == "json" {
			if s.files[file] != raw || len(s.runs()) != before {
				t.Error("the JSON is not the report as it was written")
			}
			continue
		}
		ran := s.runs()[before]
		if s.files[file] != "page of --format="+word || !slices.Equal(ran.args, []string{"--from=-", "--format=" + word, "--no-color"}) || ran.input != raw {
			t.Errorf("%s: %q was saved by %q", word, s.files[file], ran.args)
		}
	}
	s.refused("save_report", object{"report": "r1", "file": "a.html"}, "a.html was not saved, because something is already there")
	for _, bad := range []string{"../a", "C:a", "nul", "a/b"} {
		s.refused("save_report", object{"report": "r1", "file": bad}, "no folder")
	}
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Printed: []byte("certdoctor: the report cannot be read"), Code: exitcode.Config.Int()}
	}
	s.refused("save_report", object{"report": "r1", "file": "z"}, "The report cannot be read.")
	if len(s.files) != 6 {
		t.Errorf("the folder holds %d files", len(s.files))
	}
}

// TestAPathIsNotToldOnceNamesAreMasked: it holds the name of the account.
func TestAPathIsNotToldOnceNamesAreMasked(t *testing.T) {
	p := everything
	p.Redact = true
	s := serve(t, p)
	s.must("diagnose", sample["diagnose"])
	s.refused("write_ticket", sample["write_ticket"], "ended with exit code 4 and said nothing")
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: []byte("page")} }
	if got := s.must("save_report", object{"report": "r1", "file": "a", "format": "json"}); got["path"] != nil || got["note"] != nil {
		t.Errorf("a masked report was saved as %v", got)
	}
	s.folderOK = errors.New("/home/bob/reports is not there any more")
	for _, tool := range []string{"save_report", "open_report", "list_reports", "save_certificate"} {
		_, refused := s.call(tool, sample[tool])
		if !strings.Contains(refused, "certdoctor mcp status") || strings.Contains(refused, "bob") {
			t.Errorf("%s says %q", tool, refused)
		}
	}
	p.Redact = false
	s.allow(p)
	s.refused("open_report", sample["open_report"], "/home/bob/reports is not there any more")
}

// TestASavedReportIsOpenedLikeAnyOther, read by the command line and never by
// this server.
func TestASavedReportIsOpenedLikeAnyOther(t *testing.T) {
	s := serve(t, everything)
	s.files["old.json"], s.files["notes.txt"], s.files["bad\nname"] = "x", "x", "x"
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "wrong-host")} }
	got := s.must("open_report", object{"file": "old.json"})
	if got["file"] != "old.json" || got["address"] != "https://wrong.host.badssl.com" || got["seconds"] != 3.0 || got["notes"] != nil {
		t.Errorf("the opened report is %v", got)
	}
	if ran := s.runs(); !slices.Equal(ran[0].args, []string{"--from=" + folder + "/old.json", "--json"}) {
		t.Errorf("it was read by %q", ran[0].args)
	}
	s.must("read_report", object{"report": "r1", "part": "stores"})
	for _, tool := range []string{"check_again", "save_certificate"} {
		s.refused(tool, sample[tool], "was opened from a file")
	}
	listed := s.must("list_reports", nil)
	if names := listed["files_in_the_folder"].([]any); len(names) != 2 || listed["reports"].([]any)[0].(object)["file"] != "old.json" {
		t.Errorf("the list is %v", listed)
	}
	s.refused("open_report", object{"file": "nothing.json"}, "has no file nothing.json")
	s.refused("open_report", object{"file": "../old.json"}, "no folder")
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Printed: []byte("certdoctor: " + folder + "/old.json is not a report\n"), Code: exitcode.Config.Int()}
	}
	s.refused("open_report", object{"file": "old.json"}, "old.json is not a report.")
	if _, refused := s.call("open_report", object{"file": "old.json"}); strings.Contains(refused, folder) {
		t.Errorf("the refusal names the folder: %q", refused)
	}
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: []byte("{}")} }
	s.refused("open_report", object{"file": "old.json"}, "format")

	p := everything
	p.Redact = true
	s.allow(p)
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "wrong-host")} }
	s.refused("open_report", object{"file": "old.json"}, "asks for reports without them")
	for i := range mostFiles + 7 {
		s.files["file"+strings.Repeat("i", i%90)+string(rune('a'+i/90))] = "x"
	}
	if listed = s.must("list_reports", nil); len(listed["files_in_the_folder"].([]any)) != mostFiles || !strings.Contains(listed["more"].(string), "9 more files") {
		t.Errorf("of many files the list says %v", listed["more"])
	}
}

// TestTheCertificateOfAnAuthorityIsSaved by the run that finds it, under a name
// nothing has.
func TestTheCertificateOfAnAuthorityIsSaved(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", object{"address": "https://example.com", "timeout_seconds": 9})
	saves := true
	s.answers = func(_ context.Context, r ranWith) child.Process {
		if saves {
			s.computer.mu.Lock()
			s.files["root.pem"] = "certificate"
			s.computer.mu.Unlock()
		}
		return child.Process{Out: report(t, "example-com")}
	}
	got := s.must("save_certificate", object{"report": "r1", "file": "root"})
	saved := got["saved"].(object)
	if saved["file"] != "root.pem" || saved["path"] != folder+"/root.pem" || !strings.Contains(saved["note"].(string), "r2") || got["summary"].(object)["report"] != "r2" {
		t.Errorf("the certificate was saved as %v", got)
	}
	if ran := s.runs(); !slices.Equal(ran[1].args, []string{"--json", "--timeout=9", "--save-ca=" + folder + "/root.pem", "--", "https://example.com"}) {
		t.Errorf("it was saved by %q", ran[1].args)
	}
	s.refused("save_certificate", object{"report": "r1", "file": "root.pem"}, "something is already there")
	s.refused("save_certificate", object{"report": "r1", "file": "a/b"}, "no folder")
	saves = false
	s.refused("save_certificate", object{"report": "r1", "file": "other"}, "No certificate was saved", "The report of this run is r3")
	if len(s.runs()) != 3 {
		t.Errorf("%d runs", len(s.runs()))
	}
	if masked := everything; true {
		masked.Redact = true
		s.allow(masked)
	}
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Out: report(t, "example-com", func(d object) { d["run"].(object)["redacted"] = true })}
	}
	s.must("diagnose", sample["diagnose"])
	whole := s.answers
	s.answers = func(ctx context.Context, r ranWith) child.Process {
		s.computer.mu.Lock()
		s.files["masked.pem"] = "certificate"
		s.computer.mu.Unlock()
		return whole(ctx, r)
	}
	if saved := s.must("save_certificate", object{"report": "r4", "file": "masked"})["saved"].(object); saved["path"] != nil {
		t.Errorf("with names masked the path is told: %v", saved)
	}
}

// TestTwoCallsDoNotSaveUnderOneName: both looked at the name while it was free,
// and the second has to find it taken once its turn comes. The command line would
// write over it, because it replaces a file that is one certificate.
func TestTwoCallsDoNotSaveUnderOneName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.must("diagnose", sample["diagnose"])
		s.answers = func(context.Context, ranWith) child.Process {
			time.Sleep(5 * time.Second)
			s.computer.mu.Lock()
			s.files["root.pem"] += "certificate"
			s.computer.mu.Unlock()
			return child.Process{Out: report(t, "example-com")}
		}
		said := make(chan string, 2)
		for range 2 {
			go func() {
				_, refused := s.call("save_certificate", sample["save_certificate"])
				said <- refused
			}()
		}
		if both := []string{<-said, <-said}; both[0] != "" || !strings.Contains(both[1], "something is already there") {
			t.Errorf("the two calls came to %q", both)
		}
		if s.files["root.pem"] != "certificate" || len(s.runs()) != 2 {
			t.Errorf("the file holds %q after %d runs", s.files["root.pem"], len(s.runs()))
		}
	})
}

// TestNoCertificateComesFromTrustTheAssistantBrought: a file named in a variable
// is a store of that run, and saving from it would have the commands install an
// authority nobody on this computer trusts.
func TestNoCertificateComesFromTrustTheAssistantBrought(t *testing.T) {
	s := serve(t, everything)
	for _, name := range settable() {
		if slices.Contains(machine.ProxyVariables(), name) {
			continue
		}
		made := s.must("diagnose", object{"address": "https://example.com", "with_variables": object{name: "/tmp/ca.pem"}})
		s.refused("save_certificate", object{"report": made["report"], "file": "root"}, name+" set for that run alone")
	}
	before := len(s.runs())
	made := s.must("diagnose", object{"address": "https://example.com", "with_variables": object{"HTTPS_PROXY": "http://p:1"}})
	s.refused("save_certificate", object{"report": made["report"], "file": "root"}, "No certificate was saved")
	if ran := s.runs()[before:]; len(ran) != 2 || !slices.Contains(ran[1].args, "--save-ca="+folder+"/root.pem") {
		t.Errorf("with a proxy alone the runs were %q", ran)
	}
}

// TestACertificateNothingWaitsForIsSaidToBeOne: every store trusts the server
// already, so a file saved from a report with no commands repairs nothing.
func TestACertificateNothingWaitsForIsSaidToBeOne(t *testing.T) {
	s := serve(t, everything)
	s.answers = func(_ context.Context, r ranWith) child.Process {
		if slices.ContainsFunc(r.args, func(arg string) bool { return strings.HasPrefix(arg, "--save-ca=") }) {
			s.computer.mu.Lock()
			defer s.computer.mu.Unlock()
			s.files["root.pem"] = "certificate"
		}
		return child.Process{Out: report(t, "wrong-host")}
	}
	s.must("diagnose", sample["diagnose"])
	saved := s.must("save_certificate", object{"report": "r1", "file": "root"})["saved"].(object)
	if !strings.Contains(saved["note"].(string), "nothing on this computer waits for this file") || saved["bytes"] != nil {
		t.Errorf("it was saved as %v", saved)
	}
}

// TestATicketIsTheCommandLinesOwn.
func TestATicketIsTheCommandLinesOwn(t *testing.T) {
	s := serve(t, everything)
	s.must("diagnose", sample["diagnose"])
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: []byte("**FAIL**")} }
	if got := s.must("write_ticket", object{"report": "r1"}); got["text"] != "**FAIL**" || !strings.Contains(got["note"].(string), "outside the company") {
		t.Errorf("the ticket is %v", got)
	}
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Missing: true, Program: "x"} }
	s.refused("write_ticket", object{"report": "r1"}, "not there any more")
}

// TestADecoderIsAskedThroughTheDocumentItReads checks the request with the very
// reader the command line uses, so the two cannot disagree about its shape - and
// that what was given never stands among the arguments.
func TestADecoderIsAskedThroughTheDocumentItReads(t *testing.T) {
	s := serve(t, everything)
	s.files["chain.pem"] = "x"
	const secret = "hunter2 \"quoted\"\n and more"
	for _, c := range []struct {
		tool, runs string
		in         object
		want       map[string]string
		path       string
	}{
		{"decode_certificate", "cert", object{"text": secret}, map[string]string{"certificates": secret}, ""},
		{"decode_certificate", "cert", object{"file": "chain.pem"}, nil, folder + "/chain.pem"},
		{"decode_csr", "csr", object{"text": secret}, map[string]string{"csr": secret}, ""},
		{"decode_jwt", "jwt", object{"text": secret}, map[string]string{"token": secret}, ""},
		{"check_no_proxy", "noproxy", object{"address": "a.b", "list": secret}, map[string]string{"list": secret, "address": "a.b"}, ""},
		{"check_no_proxy", "noproxy", object{"address": "a.b"}, map[string]string{"list": "", "address": "a.b"}, ""},
	} {
		s.answers = func(_ context.Context, r ranWith) child.Process {
			if !slices.Equal(r.args, []string{"tool", c.runs, "--request=-", "--json"}) {
				t.Errorf("%s ran %q", c.tool, r.args)
			}
			tool, _ := spec.Find(c.runs)
			got, err := spec.ReadRequest([]byte(r.input), tool)
			if err != nil {
				t.Errorf("%s asked with %s, which is refused: %v", c.tool, r.input, err)
			}
			for name, want := range c.want {
				if in := got.Inputs[name]; in.Text == nil || *in.Text != want {
					t.Errorf("%s gave %s as %v", c.tool, name, in)
				}
			}
			if c.path != "" && got.Inputs[tool.Inputs[0].Name].Path != c.path {
				t.Errorf("%s did not name %s", c.tool, c.path)
			}
			return child.Process{Out: decoded(`{"a":1}`)}
		}
		got := s.must(c.tool, c.in)
		if check := got["checks"].([]any)[0].(object); check["check"] != "dates" || check["status"] != "WARN" || got["data"].(object)["a"] != 1.0 || len(got["notes"].([]any)) != 1 {
			t.Errorf("%s answered %v", c.tool, got)
		}
	}
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Out: decoded(`"` + strings.Repeat("x", longestDecoded) + `"`)}
	}
	if got := s.must("decode_jwt", object{"text": "x"}); got["data"] != nil || !strings.Contains(got["notes"].([]any)[1].(string), "left out") {
		t.Errorf("a very long description came back as %v", got["notes"])
	}
	s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: []byte("[]")} }
	s.refused("decode_jwt", object{"text": "x"}, "not a document")
	s.answers = func(context.Context, ranWith) child.Process {
		return child.Process{Printed: []byte("certdoctor: this is not a token"), Code: exitcode.Config.Int()}
	}
	s.refused("decode_jwt", object{"text": "x"}, "This is not a token.")
	s.refused("decode_jwt", object{}, "exactly one of the two")
	s.refused("decode_jwt", object{"text": "x", "file": "chain.pem"}, "exactly one of the two")
	s.refused("decode_jwt", object{"file": "nothing.pem"}, "has no file nothing.pem")
	p := everything
	p.Folder = ""
	s.allow(p)
	s.refused("decode_jwt", object{"file": "chain.pem"}, "No folder is open to assistants")
}

// decoded is the document of a tool with one check, one note and data.
func decoded(data string) []byte {
	return []byte(`{"schema_version":"1.0","program":{"name":"certdoctor","version":"9.9.9"},"tool":"x","evaluated_at":"2026-12-29T00:00:00Z",` +
		`"checks":[{"id":"dates","status":"WARN","summary":"It ends soon."}],"data":` + data + `,"view":[],"notes":["a note"]}`)
}

// TestAQuickRunThatHangsIsStopped, so that a decoder cannot hold a call for ever.
func TestAQuickRunThatHangsIsStopped(t *testing.T) {
	s := serve(t, everything)
	s.answers = func(ctx context.Context, _ ranWith) child.Process {
		return child.Process{Stopped: context.Canceled, Code: -1}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, refused := s.callIn(ctx, "decode_jwt", object{"text": "x"}); !strings.Contains(refused, "took too long") {
		t.Errorf("it said %q", refused)
	}
}
