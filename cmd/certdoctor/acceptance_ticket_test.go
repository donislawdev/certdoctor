//go:build acceptance

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/exitcode"
)

// TestTheShippedBinaryWritesAnExtractForATicket drives --format ticket the way a
// person and the window do: of a run, and of the report that run saved. The
// extract has the certificate the server sent and nothing of this machine's
// trust stores, and both ways give the same text but for the moment of the run.
func TestTheShippedBinaryWritesAnExtractForATicket(t *testing.T) {
	target := aLoopbackTarget(t)
	r := runProgram(t, target, "--format", "ticket")
	if r.code != exitcode.Diagnosis.Int() {
		t.Fatalf("the run ended with %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{"**FAIL** - `" + target, "### Certificates from the server", "1. `CN=", "This is an extract."} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the extract has no %q:\n%s", want, r.stdout)
		}
	}

	dir := t.TempDir()
	saved := filepath.Join(dir, "saved.json")
	startProgram(t, invocation{dir: dir}, target, "--json", "--out", saved)
	again := pipeInto(t, saved, "--from", "-", "--format", "ticket")
	if again.code != exitcode.OK.Int() || !strings.HasPrefix(again.stdout, "**FAIL** - `"+target) {
		t.Errorf("the extract of a saved report ended with %d and wrote %q: %s", again.code, again.stdout, again.stderr)
	}
}
