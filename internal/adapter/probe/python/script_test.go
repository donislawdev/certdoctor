package python

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// startsAProgram tries to start a program in two ways and prints how each ended.
// The program is a name nothing has, so nothing is started where the question
// does not refuse either - the way it fails then is another one.
const startsAProgram = `
import subprocess
said = []
try:
    subprocess.Popen(['certdoctor-no-such-program'])
except Exception as e:
    said.append(str(e))
try:
    said.append(os.system('certdoctor-no-such-program'))
except Exception as e:
    said.append(str(e))
sys.stdout.write('\n' + json.dumps(said))
`

// THE PYTHON THAT IS ASKED STARTS NO PROGRAM OF ITS OWN - OBS279. pip's
// truststore asks Python which system it is on, and on Windows Python can answer
// by running cmd.exe, which runs whatever is set up for every Command Prompt.
//
// AN OLDER PYTHON IS LEFT OUT, because before 3.8 there is nothing to refuse
// with, and pip has no truststore there. The canary is the same code without the
// script: it has to fail in some other way, or the test would read any failure
// as the refusal.
func TestTheQuestionStartsNoProgramOfItsOwn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	open := func(path string) (io.ReadCloser, error) { return os.Open(path) }
	m := machine{source: open, alias: file.LiveAppAlias(), run: probe.Without(withheld...), platform: runtime.GOOS}
	found, err := m.interpreters(ctx, filepath.SplitList(os.Getenv("PATH")))
	if err != nil {
		t.Fatalf("asking fell over: %v", err)
	}
	if len(found) == 0 || strings.HasPrefix(found[0].reply.Version, "3.7.") {
		t.Skip("no python on PATH that can refuse")
	}
	const refused = "this question starts no program"
	ask := func(text string) []any {
		t.Helper()
		out, err := m.run(ctx, found[0].path, "-I", "-S", "-B", "-c", text)
		if err != nil {
			t.Fatalf("%s did not run: %v", found[0].path, err)
		}
		lines := strings.Split(strings.TrimSpace(out.Stdout), "\n")
		var said []any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &said); err != nil || len(said) != 2 {
			t.Fatalf("the answer was %q: %v", out.Stdout, err)
		}
		return said
	}
	for _, said := range ask(script + startsAProgram) {
		if said != refused {
			t.Errorf("a program was allowed to start, or failed for another reason: %v", said)
		}
	}
	for _, said := range ask("import json, os, sys" + startsAProgram) {
		if said == refused {
			t.Error("the refusal is there without the script, so this test reads something else")
		}
	}
}
