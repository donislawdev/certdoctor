package mcp

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// ranWith is one run of the command line as this package asked for it.
type ranWith struct {
	args  []string
	input string
	set   map[string]string
}

// computer is the person, their disk and the command line around one server,
// each of them something a test can look at and change.
type computer struct {
	mu       sync.Mutex
	allows   assistants.Permission
	unusable error
	ran      []ranWith
	files    map[string]string
	folderOK error
	// answers is what the command line answers a run with.
	answers func(ctx context.Context, r ranWith) child.Process
}

// folder is the folder open to assistants on it.
const folder = "/reports"

// everything is all there is to allow.
var everything = assistants.Permission{Read: true, Diagnose: true, Folder: folder}

func (m *computer) allow(p assistants.Permission) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allows, m.unusable = p, nil
}

func (m *computer) runs() []ranWith {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.ran)
}

func (m *computer) connection() Connection {
	place := func(_, name string) (string, bool, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, there := m.files[name]
		return folder + "/" + name, !there, m.folderOK
	}
	return Connection{
		In: strings.NewReader(""), Out: io.Discard, Log: io.Discard, Version: "9.9.9", System: "windows",
		Runtimes: []string{"git", "java"},
		Allowed: func() (assistants.Permission, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.unusable != nil {
				return assistants.Permission{}, m.unusable
			}
			return m.allows, nil
		},
		Run: func(ctx context.Context, args []string, input []byte, set map[string]string) child.Process {
			r := ranWith{args, string(input), set}
			m.mu.Lock()
			m.ran = append(m.ran, r)
			answers := m.answers
			m.mu.Unlock()
			return answers(ctx, r)
		},
		Host: func(address string) (string, error) {
			u, err := url.Parse(address)
			if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
				return "", errors.New("it has no http:// or https:// scheme")
			}
			return u.Hostname(), nil
		},
		Proxy: func(value string) (string, bool) {
			_, server, found := strings.Cut(value, "://")
			if !found {
				server = value
			}
			host, _, _ := strings.Cut(server[strings.LastIndex(server, "@")+1:], ":")
			return host, value != ""
		},
		Masked: func(text string) string { return strings.ReplaceAll(text, "/home/bob/", "/home/[name-1]/") },
		Folder: Folder{
			Names: func(string) ([]string, error) {
				m.mu.Lock()
				defer m.mu.Unlock()
				names := []string{}
				for name := range m.files {
					names = append(names, name)
				}
				slices.Sort(names)
				return names, m.folderOK
			},
			Place: place,
			Save: func(folder, name string, data []byte) (string, error) {
				path, vacant, err := place(folder, name)
				if err != nil {
					return "", err
				}
				if !vacant {
					return "", errors.New("something is already there")
				}
				m.mu.Lock()
				defer m.mu.Unlock()
				m.files[name] = string(data)
				return path, nil
			},
		},
	}
}

// served is one server on one computer.
type served struct {
	*testing.T
	*computer
	*session
	host protocol.Host
}

// serve starts a server for p on a computer whose command line answers every
// diagnosis with a report of a server nobody trusts.
func serve(t *testing.T, p assistants.Permission) *served {
	t.Helper()
	m := &computer{allows: p, files: map[string]string{}}
	m.answers = func(_ context.Context, r ranWith) child.Process {
		return child.Process{Out: report(t, "untrusted-root", func(d object) {
			if slices.Contains(r.args, "--redact") {
				d["run"].(object)["redacted"] = true
			}
		}), Code: exitcode.Diagnosis.Int()}
	}
	log := protocol.NewLog(io.Discard, "test")
	t.Cleanup(func() { log.End(time.Second) })
	s := newSession(m.connection(), log, time.Minute)
	t.Cleanup(func() { s.jobs.end(); s.jobs.settle(5 * time.Second) })
	return &served{T: t, computer: m, session: s, host: s.host()}
}

type object = map[string]any

// call calls a tool and answers what it said or why it refused.
func (s *served) call(name string, arguments object) (object, string) {
	s.Helper()
	return s.callIn(context.Background(), name, arguments)
}

func (s *served) callIn(ctx context.Context, name string, arguments object) (object, string) {
	s.Helper()
	raw, err := json.Marshal(arguments)
	if err != nil {
		s.Fatal(err)
	}
	result := s.host.Call(ctx, name, jsontext.Value(raw), func(float64, float64, string) {})
	if result.Refused != "" {
		return nil, result.Refused
	}
	var out object
	if err := json.Unmarshal(result.JSON, &out); err != nil {
		s.Fatalf("%s answered with something that is not an object: %s", name, result.JSON)
	}
	return out, ""
}

// must is call for a tool that has to answer.
func (s *served) must(name string, arguments object) object {
	s.Helper()
	out, refused := s.call(name, arguments)
	if refused != "" {
		s.Fatalf("%s %v was refused: %s", name, arguments, refused)
	}
	return out
}

// refused is call for a tool that has to refuse, with every one of the words.
func (s *served) refused(name string, arguments object, words ...string) {
	s.Helper()
	out, refused := s.call(name, arguments)
	if refused == "" {
		s.Fatalf("%s %v answered %v", name, arguments, out)
	}
	for _, w := range words {
		if !strings.Contains(refused, w) {
			s.Errorf("%s %v was refused with %q, which does not say %q", name, arguments, refused, w)
		}
	}
}

// report is one of the reports the command line wrote, with some of it changed.
func report(t testing.TB, name string, edits ...func(d object)) []byte {
	t.Helper()
	raw, err := os.ReadFile("../document/testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var d object
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	for _, edit := range edits {
		edit(d)
	}
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sample are arguments each tool takes, for the tests that call all of them.
var sample = map[string]object{
	"get_status": {}, "diagnose": {"address": "https://example.com"}, "diagnose_many": {"addresses": []string{"https://example.com"}},
	"check_again": {"report": "r1"}, "read_report": {"report": "r1"}, "compare_reports": {"earlier": "r1", "later": "r1"},
	"list_reports": {}, "write_ticket": {"report": "r1"}, "open_report": {"file": "a.json"}, "save_report": {"report": "r1", "file": "b"},
	"save_certificate": {"report": "r1", "file": "root"}, "decode_certificate": {"text": "x"}, "decode_csr": {"text": "x"},
	"decode_jwt": {"text": "x"}, "check_no_proxy": {"address": "https://example.com"}, "explain": {}, "job_status": {}, "stop_job": {"job": "j1"},
}

// TestNothingIsDoneWithoutThePersonsWord walks every tool under every level of
// permission. What each needs is written out here rather than read from the
// catalogue, so a tool that asks for less than it uses is seen.
func TestNothingIsDoneWithoutThePersonsWord(t *testing.T) {
	const reading, running, saving, runningAndSaving = "read", "diagnose", "save", "diagnose and save"
	needs := map[string]string{
		"get_status": "", "diagnose": running, "diagnose_many": running, "check_again": running, "read_report": reading,
		"compare_reports": reading, "list_reports": reading, "write_ticket": reading, "open_report": saving, "save_report": saving,
		"save_certificate": runningAndSaving, "decode_certificate": reading, "decode_csr": reading, "decode_jwt": reading,
		"check_no_proxy": reading, "explain": reading, "job_status": reading, "stop_job": reading,
	}
	levels := map[string]struct {
		allows assistants.Permission
		opens  []string
	}{
		"nothing":         {assistants.Permission{Folder: folder}, []string{""}},
		"reading":         {assistants.Permission{Read: true}, []string{"", reading}},
		"reading, saving": {assistants.Permission{Read: true, Folder: folder}, []string{"", reading, saving}},
		"running":         {assistants.Permission{Read: true, Diagnose: true}, []string{"", reading, running}},
	}
	for level, l := range levels {
		s := serve(t, l.allows)
		for _, tool := range tools() {
			need, known := needs[tool.Name]
			if !known || sample[tool.Name] == nil {
				t.Fatalf("the tool %s is not in this test", tool.Name)
			}
			if slices.Contains(l.opens, need) {
				continue
			}
			before := len(s.runs())
			s.refused(tool.Name, sample[tool.Name], "certdoctor mcp allow", "next call")
			if len(s.runs()) != before {
				t.Errorf("with %s allowed, %s ran the command line", level, tool.Name)
			}
		}
	}
	if len(needs) != len(tools()) {
		t.Errorf("this test names %d tools and there are %d", len(needs), len(tools()))
	}
}

// TestADamagedPermissionAllowsNothingAndSaysWhy is the case a person has to be
// told about, because everything stopped and they changed nothing.
func TestADamagedPermissionAllowsNothingAndSaysWhy(t *testing.T) {
	s := serve(t, everything)
	s.unusable = errors.New("the file cannot be used, because it is damaged")
	for name, arguments := range sample {
		if name != "get_status" {
			s.refused(name, arguments, "The file cannot be used, because it is damaged.")
		}
	}
	got := s.must("get_status", nil)
	if got["unusable"] != "The file cannot be used, because it is damaged." || got["allowed"].(object)["read"] != false {
		t.Errorf("get_status answered %v", got)
	}
	if len(s.runs()) != 0 {
		t.Error("the command line was run")
	}
}

// TestAnErrorDoesNotTellTheAccountOnceNamesAreMasked, wherever it comes from:
// the program, what it printed, the file with the permission. While names are not
// masked the path is told, because it is what helps.
func TestAnErrorDoesNotTellTheAccountOnceNamesAreMasked(t *testing.T) {
	const program = "/home/bob/certdoctor"
	for name, c := range map[string]struct {
		p         child.Process
		tool      string
		arguments object
	}{
		"gone":               {child.Process{Program: program, Missing: true}, "diagnose", sample["diagnose"]},
		"gone, one of many":  {child.Process{Program: program, Missing: true}, "diagnose_many", sample["diagnose_many"]},
		"not started":        {child.Process{Program: "x", StartFailed: errors.New(program + ": denied")}, "decode_jwt", sample["decode_jwt"]},
		"what a run printed": {child.Process{Printed: []byte("certdoctor: " + program + " is a folder"), Code: exitcode.Config.Int()}, "diagnose", sample["diagnose"]},
	} {
		for _, masked := range []bool{true, false} {
			p := everything
			p.Redact = masked
			s := serve(t, p)
			s.answers = func(context.Context, ranWith) child.Process { return c.p }
			out, refused := s.call(c.tool, c.arguments)
			said := fmt.Sprint(out, refused)
			if want := map[bool]string{true: "/home/[name-1]/certdoctor", false: program}[masked]; !strings.Contains(said, want) {
				t.Errorf("%s, with names masked %v: %s, want %s in it", name, masked, said, want)
			}
		}
	}
	s := serve(t, everything)
	s.unusable = errors.New("/home/bob/.certdoctor/assistants.json cannot be used")
	if got := fmt.Sprint(s.must("get_status", nil)["unusable"]); strings.Contains(got, "bob") {
		t.Errorf("get_status says %q, and whether to mask names is not known", got)
	}
	s.refused("diagnose", sample["diagnose"], "/home/[name-1]/.certdoctor/assistants.json")
}

// TestTheStatusSaysWhatIsAllowed and leaves out what the person asked to mask.
func TestTheStatusSaysWhatIsAllowed(t *testing.T) {
	p := everything
	p.Hosts = []string{"*.example.com"}
	s := serve(t, p)
	allowed := s.must("get_status", nil)["allowed"].(object)
	if allowed["diagnose"] != true || allowed["save_files"] != true || allowed["folder"] != folder || len(allowed["only_these_hosts"].([]any)) != 1 {
		t.Errorf("the status is %v", allowed)
	}
	p.Redact = true
	s.allow(p)
	if allowed = s.must("get_status", nil)["allowed"].(object); allowed["folder"] != nil || allowed["host_names_masked"] != true {
		t.Errorf("with names masked the status is %v", allowed)
	}
	p.Read = false
	s.allow(p)
	if allowed = s.must("get_status", nil)["allowed"].(object); allowed["only_these_hosts"] != nil || allowed["save_files"] != false {
		t.Errorf("with nothing allowed the status names %v", allowed)
	}
}

// TestAnAppIsServedFromItsFirstLineToItsLast goes through the two ends an app
// has, from the handshake to the end of the server.
func TestAnAppIsServedFromItsFirstLineToItsLast(t *testing.T) {
	s := serve(t, everything)
	con := s.connection()
	fromApp, app := io.Pipe()
	toApp, out := io.Pipe()
	con.In, con.Out = fromApp, out
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		Serve(context.Background(), con)
		_ = out.Close()
	}()
	lines := bufio.NewReader(toApp)
	ask := func(line string) object {
		t.Helper()
		if _, err := io.WriteString(app, line+"\n"); err != nil {
			t.Fatal(err)
		}
		answer, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var got object
		if err := json.Unmarshal(answer, &got); err != nil {
			t.Fatal(err)
		}
		return got["result"].(object)
	}
	hello := ask(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if hello["serverInfo"].(object)["name"] != assistants.ServerName || !strings.HasPrefix(hello["instructions"].(string), "Cert Doctor finds out why") {
		t.Errorf("the server introduced itself as %v", hello)
	}
	if listed := ask(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)["tools"].([]any); len(listed) != len(tools()) {
		t.Errorf("%d tools were listed", len(listed))
	}
	got := ask(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diagnose","arguments":{"address":"https://untrusted-root.badssl.com"}}}`)
	if said := got["content"].([]any)[0].(object)["text"].(string); got["isError"] == true || !strings.Contains(said, `"result":"FAIL"`) {
		t.Errorf("the diagnosis came back as %v", got)
	}
	_ = app.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not end with the app")
	}
}
