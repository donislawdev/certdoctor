package childprocess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
)

// roleVariable asks the test binary to be something other than the tests: the
// program that starts the command line (roleParent), or the command line it
// starts (roleCommandLine).
const (
	roleVariable    = "CERTDOCTOR_CHILDPROCESS_TEST_ROLE"
	roleParent      = "parent"
	roleRenamed     = "renamed"
	roleCommandLine = "commandline"
)

func TestMain(m *testing.M) {
	switch os.Getenv(roleVariable) {
	case roleParent:
		os.Exit(actAsParent(Beside, os.Args[1:]))
	case roleRenamed:
		os.Exit(actAsParent(Itself, os.Args[1:]))
	case roleCommandLine:
		os.Exit(actAsCommandLine(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// What the command line does, chosen by the last argument it is handed.
const (
	answerReport = "report"
	answerFlood  = "flood"
	answerWait   = "wait"
	// answerEcho writes back what it reads on standard input, and answerInput
	// does the same when it is handed nothing - which has to be nothing, and
	// at once.
	answerEcho  = "echo"
	answerInput = "input"
)

// echoed is what the parent hands over on standard input for answerEcho.
const echoed = `{"schema_version":"2.8"}`

// actAsCommandLine writes what it was asked on standard output, a sentence on
// standard error and ends with DIAGNOSIS - or writes more than is kept, waits
// until it is stopped, or writes back what it was handed.
func actAsCommandLine(args []string) int {
	switch args[len(args)-1] {
	case answerEcho, answerInput:
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			return 1
		}
		return 0
	case answerFlood:
		chunk := strings.Repeat("x", 1<<20)
		for written := 0; written <= child.MaxDocument; written += len(chunk) {
			fmt.Fprint(os.Stdout, chunk)
		}
		return 4
	case answerWait:
		time.Sleep(time.Minute)
		return 4
	}
	fmt.Fprint(os.Stdout, strings.Join(args, " "))
	fmt.Fprint(os.Stderr, "a note\n")
	return 4
}

// found is what a parent found, written for the test to read.
type found struct {
	Program, StartFailed, Out, Printed, Stopped string
	Missing, OutTooLong                         bool
	OutLength, Code                             int
	TookMS                                      int64
}

// actAsParent runs the command line in its own folder and writes what came of
// it. A run asked to wait is cancelled after a moment.
func actAsParent(at Place, args []string) int {
	ctx := context.Background()
	if args[len(args)-1] == answerWait {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		time.AfterFunc(200*time.Millisecond, cancel)
	}
	var input []byte
	if args[len(args)-1] == answerEcho {
		input = []byte(echoed)
	}
	began := time.Now()
	p := Run(ctx, at, args, input, append(os.Environ(), roleVariable+"="+roleCommandLine))
	f := found{Program: p.Program, Missing: p.Missing, Printed: string(p.Printed), OutLength: len(p.Out),
		OutTooLong: p.OutTooLong, Code: p.Code, TookMS: time.Since(began).Milliseconds()}
	if len(p.Out) < 200 {
		f.Out = string(p.Out)
	}
	if p.StartFailed != nil {
		f.StartFailed = p.StartFailed.Error()
	}
	if p.Stopped != nil {
		f.Stopped = p.Stopped.Error()
	}
	if json.NewEncoder(os.Stdout).Encode(f) != nil {
		return 1
	}
	return 0
}

// TestTheCommandLineInThisFolderIsRun starts the command line for real. A copy
// of the test binary in a temporary directory stands for the program that asks,
// so what it starts is looked for there: nothing there is the program that is
// missing, and a second copy under the command line's name is run with the
// arguments, kept to the limits, given its exit code, and stopped when its run
// is cancelled.
func TestTheCommandLineInThisFolderIsRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	parent := filepath.Join(dir, "parent"+filepath.Ext(exe))
	copyFile(t, exe, parent)
	askAs := func(role string, args ...string) found {
		t.Helper()
		cmd := exec.Command(parent, args...)
		cmd.Env = append(os.Environ(), roleVariable+"="+role)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("the program that starts the command line failed: %v", err)
		}
		var f found
		if err := json.Unmarshal(out, &f); err != nil {
			t.Fatalf("the program that starts the command line wrote %q: %v", out, err)
		}
		return f
	}
	ask := func(args ...string) found { t.Helper(); return askAs(roleParent, args...) }

	// The command line starts itself, whatever a person called the file - and
	// here nothing called certdoctor is beside it.
	if f := askAs(roleRenamed, "--json", "--", answerReport); f.Missing || f.Out != "--json -- report" || !samePath(f.Program, parent) {
		t.Errorf("a command line under another name started %+v, want itself", f)
	}

	program := filepath.Join(dir, File)
	if f := ask("--json", "--", answerReport); !f.Missing || !samePath(f.Program, program) || f.StartFailed != "" {
		t.Fatalf("nothing in the folder was answered as %+v, want the program %s missing", f, program)
	}

	copyFile(t, exe, program)
	if f := ask("--json", "--timeout=5", "--", answerReport); f.Out != "--json --timeout=5 -- report" ||
		f.Printed != "a note\n" || f.Code != 4 || f.OutTooLong || f.Stopped != "" || !samePath(f.Program, program) {
		t.Errorf("the run left %+v", f)
	}
	if f := ask("--json", "--", answerFlood); !f.OutTooLong || f.OutLength != child.MaxDocument || f.Code != 4 {
		t.Errorf("a run writing more than is kept left %+v", f)
	}
	f := ask("--json", "--", answerWait)
	if f.Stopped != context.Canceled.Error() || time.Duration(f.TookMS)*time.Millisecond > StopWait+10*time.Second {
		t.Errorf("a cancelled run left %+v", f)
	}
	if f := ask("--from=-", "--", answerEcho); f.Out != echoed || f.Code != 0 {
		t.Errorf("a run handed the report on standard input wrote back %q with code %d, want %q and 0", f.Out, f.Code, echoed)
	}
	if f := ask("--json", "--", answerInput); f.Out != "" || f.Code != 0 || time.Duration(f.TookMS)*time.Millisecond > 10*time.Second {
		t.Errorf("a run handed nothing read %q with code %d after %d ms, want nothing at once", f.Out, f.Code, f.TookMS)
	}
}

// TestAFileTheSystemWillNotStartIsNotAMissingOne - what is there and does not
// start is told apart from nothing being there, because the advice differs.
func TestAFileTheSystemWillNotStartIsNotAMissingOne(t *testing.T) {
	program, err := Program(Beside)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("not a program"), 0o755); err != nil {
		t.Skipf("the folder of the test binary cannot be written: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(program) })
	if p := Run(context.Background(), Beside, []string{"--json"}, nil, os.Environ()); p.Missing || p.StartFailed == nil {
		t.Errorf("a file that is no program was answered as %+v", p)
	}
}

// samePath compares two spellings of one path: a temporary directory is often
// behind a link on macOS, and the system answers the running program's path
// with it followed.
func samePath(a, b string) bool {
	if a == b {
		return true
	}
	dirA, errA := filepath.EvalSymlinks(filepath.Dir(a))
	dirB, errB := filepath.EvalSymlinks(filepath.Dir(b))
	return errA == nil && errB == nil && dirA == dirB && filepath.Base(a) == filepath.Base(b)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}
