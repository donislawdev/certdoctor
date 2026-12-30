//go:build acceptance

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// anApp is a program talking to certdoctor mcp the way an AI app does: one line
// at a time, with the pipe kept open between them.
type anApp struct {
	*testing.T
	in    io.WriteCloser
	lines chan string
	ended chan error
	next  int
}

// longestAnswer bounds the wait for one answer. The server itself answers with a
// job after twenty seconds, so anything past this is a server that hangs.
const longestAnswer = 90 * time.Second

// connects starts the server for an account whose home folder is home.
func connects(t *testing.T, home, dir string) *anApp {
	t.Helper()
	cmd := exec.Command(theBinary(t), "mcp")
	cmd.Dir = dir
	cmd.Env = append(minimalEnvironment(), homeAt(home)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("the server could not be started: %v", err)
	}
	a := &anApp{T: t, in: in, lines: make(chan string, 64), ended: make(chan error, 1)}
	go func() {
		scan := bufio.NewScanner(out)
		scan.Buffer(nil, 1<<24)
		for scan.Scan() {
			a.lines <- scan.Text()
		}
		close(a.lines)
		a.ended <- cmd.Wait()
	}()
	t.Cleanup(func() {
		in.Close()
		_ = cmd.Process.Kill()
	})
	a.asks("initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"acceptance","version":"1"}}`)
	return a
}

// homeAt are the variables that say where the account's home folder is, on every
// system.
func homeAt(home string) []string { return []string{"HOME=" + home, "USERPROFILE=" + home} }

// asks sends one request and answers with its result.
func (a *anApp) asks(method, params string) map[string]any {
	a.Helper()
	a.next++
	id := float64(a.next)
	line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": a.next, "method": method, "params": json.RawMessage(params)})
	if err != nil {
		a.Fatal(err)
	}
	if _, err := a.in.Write(append(line, '\n')); err != nil {
		a.Fatalf("the server took no more: %v", err)
	}
	late := time.After(longestAnswer)
	for {
		select {
		case <-late:
			a.Fatalf("%s was not answered in %v", method, longestAnswer)
		case said, open := <-a.lines:
			if !open {
				a.Fatalf("the server ended instead of answering %s", method)
			}
			var m struct {
				ID     any            `json:"id"`
				Result map[string]any `json:"result"`
				Error  any            `json:"error"`
			}
			if err := json.Unmarshal([]byte(said), &m); err != nil {
				a.Fatalf("a line that is not JSON came out: %q", said)
			}
			if m.ID != id {
				continue // a line of the log or of progress
			}
			if m.Error != nil {
				a.Fatalf("%s: %v", method, m.Error)
			}
			return m.Result
		}
	}
}

// calls uses one tool and answers with its text, and whether it was refused.
func (a *anApp) calls(tool, arguments string) (string, bool) {
	a.Helper()
	got := a.asks("tools/call", `{"name":"`+tool+`","arguments":`+arguments+`}`)
	refused, _ := got["isError"].(bool)
	return got["content"].([]any)[0].(map[string]any)["text"].(string), refused
}

// leaves closes the app's end, after which the server has to go by itself.
func (a *anApp) leaves() {
	a.Helper()
	a.in.Close()
	for range a.lines {
		// Read to the end, because a server whose output nobody reads waits.
	}
	select {
	case err := <-a.ended:
		if err != nil {
			a.Errorf("the server ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		a.Error("the server stayed after its app was gone")
	}
}

// TestTheShippedBinaryAnswersAnAssistantOnlyWhenAllowed is the promise of ADR195
// on the program people get: off until somebody turns it on, on without starting
// anything again, and off again at once - with one file as the only trace.
func TestTheShippedBinaryAnswersAnAssistantOnlyWhenAllowed(t *testing.T) {
	home, dir, reports := t.TempDir(), t.TempDir(), t.TempDir()
	person := func(args ...string) {
		t.Helper()
		if got := startProgram(t, invocation{dir: dir, env: homeAt(home)}, append([]string{"mcp"}, args...)...); got.code != 0 {
			t.Fatalf("mcp %v ended with %d: %s", args, got.code, got.stderr)
		}
	}
	target := aLoopbackTarget(t)
	diagnose := `{"address":"` + target + `"}`

	app := connects(t, home, dir)
	if tools := app.asks("tools/list", `{}`)["tools"].([]any); len(tools) < 10 {
		t.Errorf("%d tools are offered", len(tools))
	}
	if said, refused := app.calls("diagnose", diagnose); !refused || !strings.Contains(said, "certdoctor mcp allow") {
		t.Fatalf("before anybody allowed it a diagnosis answered %q", said)
	}
	if left := census(t, home); len(left) != 0 {
		t.Errorf("a server nobody allowed left %v", left)
	}

	person("allow", "diagnose", "--only", "127.0.0.1")
	said, refused := app.calls("diagnose", diagnose)
	if refused || !strings.Contains(said, `"report":"r1"`) || !strings.Contains(said, target) {
		t.Fatalf("once allowed, a diagnosis answered %q", said)
	}
	if said, refused := app.calls("diagnose", `{"address":"https://localhost:1"}`); !refused || !strings.Contains(said, "localhost is not on it") {
		t.Errorf("an address outside the list answered %q", said)
	}
	if said, refused := app.calls("save_report", `{"report":"r1","file":"a.html"}`); !refused || !strings.Contains(said, "--folder") {
		t.Errorf("without a folder a report was saved: %q", said)
	}
	person("allow", "save", "--folder", reports)
	if said, refused := app.calls("save_report", `{"report":"r1","file":"a.html"}`); refused {
		t.Errorf("with a folder a report was not saved: %q", said)
	}
	if page, err := os.ReadFile(filepath.Join(reports, "a.html")); err != nil || !strings.Contains(string(page), "<!doctype html>") && !strings.Contains(string(page), "<!DOCTYPE html>") {
		t.Errorf("the saved report is no page: %v", err)
	}
	if said, refused := app.calls("save_report", `{"report":"r1","file":"a.html"}`); !refused {
		t.Errorf("the saved report was replaced: %q", said)
	}

	person("deny")
	if said, refused := app.calls("read_report", `{"report":"r1"}`); !refused {
		t.Errorf("after deny a report was still read: %q", said)
	}
	app.leaves()
	if left := appeared(nil, census(t, home)); !slices.Equal(left, []string{".certdoctor/assistants.json"}) {
		t.Errorf("the home folder holds %v", left)
	}
	if left := census(t, dir); len(left) != 0 {
		t.Errorf("the folder it was started in holds %v", left)
	}
}

// TestTheShippedBinaryStopsWithItsApp: a person who closes the app in the middle
// of a diagnosis is not left with programs asking the network.
func TestTheShippedBinaryStopsWithItsApp(t *testing.T) {
	home := t.TempDir()
	if got := startProgram(t, invocation{env: homeAt(home)}, "mcp", "allow", "diagnose"); got.code != 0 {
		t.Fatal(got.stderr)
	}
	app := connects(t, home, t.TempDir())
	line := `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"diagnose","arguments":{"address":"` + aLoopbackTarget(t) + `"}}}`
	if _, err := io.WriteString(app.in, line+"\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	app.leaves()
}
