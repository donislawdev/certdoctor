package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor"
	"github.com/donislawdev/certdoctor/internal/adapter/account"
	"github.com/donislawdev/certdoctor/internal/adapter/childprocess"
	"github.com/donislawdev/certdoctor/internal/gui/request"
)

// TestASecondStartHandsOverTheFlagTheDriverAndTheCode starts this test binary
// for real, the way the window starts itself again: the child is TestMain in
// childAgain mode, which exits childStartedRight only when it was handed the
// arguments it was given plus the flag and the driver variable in its
// environment. Its code has to come back as the answer, because a second
// process that refused has said so already and its code is the window's.
func TestASecondStartHandsOverTheFlagTheDriverAndTheCode(t *testing.T) {
	t.Setenv(childVariable, childAgain)
	t.Setenv(softwareDriver, "")
	code, err := startAgain(childAgainArgs)
	if err != nil {
		t.Fatalf("starting this program again failed: %v", err)
	}
	if code != childStartedRight {
		t.Errorf("the second process answered %d - want %d, which it gives only when it was started with %q and %s=%s "+
			"(%d means it was started some other way)", code, childStartedRight, childAgainArgs, softwareDriver,
			softwareLLVMPipe, childStartedWrong)
	}
}

// plantedVariable is a variable no machine has, which the account is given
// after the window opened.
const plantedVariable = "CERTDOCTOR_TEST_SET_LATER"

// actAsCommandLine is the test binary standing in for certdoctor beside the
// window: it writes the value of plantedVariable it was started with.
func actAsCommandLine() int {
	fmt.Fprint(os.Stdout, os.Getenv(plantedVariable))
	return 0
}

// portAnswer is what a childPort process found, written for the test to read.
type portAnswer struct {
	Out                   string
	Missing, OldVariables bool
	Code                  int
}

// actAsWindow is the test binary standing in for the window: it runs the
// command line beside itself through the real port, the way the window does,
// and writes what came of it. The command line it starts is the test binary
// again, standing in for certdoctor.
func actAsWindow(args []string) int {
	if err := os.Setenv(childVariable, childCommandLine); err != nil {
		return 1
	}
	// The account has the variable from the second reading on.
	var kept []string
	port := commandLinePort{account.Open(func() (account.Variables, error) {
		defer func() { kept = []string{plantedVariable + "=after"} }()
		return account.Of(kept), nil
	})}
	p := port.Run(context.Background(), args, nil)
	a := portAnswer{Out: string(p.Out), Missing: p.Missing, OldVariables: p.OldVariables, Code: p.Code}
	if err := json.NewEncoder(os.Stdout).Encode(a); err != nil {
		return 1
	}
	return 0
}

// TestARunFromTheWindowHasTheAccountsVariables starts the command line the way
// the window does, for real: a copy of the test binary in a temporary directory
// stands for the window, and a second copy under the command line's name for
// the program beside it. How such a process is run is internal/adapter/childprocess's
// to test. What is the window's is that the run is given a variable the
// account got after the window opened.
func TestARunFromTheWindowHasTheAccountsVariables(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	window := filepath.Join(dir, "window"+filepath.Ext(exe))
	copyFile(t, exe, window)
	ask := func() portAnswer {
		t.Helper()
		cmd := exec.Command(window, "--json", "--", "https://example.com")
		cmd.Env = append(os.Environ(), childVariable+"="+childPort)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("the window standing in for the real one failed: %v", err)
		}
		var a portAnswer
		if err := json.Unmarshal(out, &a); err != nil {
			t.Fatalf("the window standing in for the real one wrote %q: %v", out, err)
		}
		return a
	}
	if a := ask(); !a.Missing {
		t.Fatalf("nothing beside the window was answered as %+v", a)
	}
	copyFile(t, exe, filepath.Join(dir, childprocess.File))
	if a := ask(); a.Out != "after" || a.OldVariables || a.Code != 0 {
		t.Errorf("a variable the account was given after the window opened reached the run as %+v", a)
	}
}

// TestTheWindowCallsTheCommandLineByItsOwnName holds the window's two
// spellings of the command line's name to the one the command line itself
// takes from certdoctor.Name: request.Command, which the window strips off
// what the command line printed and starts a saved report's name with, and
// the file it runs beside itself. The name the window shows for the product is
// another one (ADR148), and the two were one key until then - so a window that
// went back to calling the command by its title would be caught here.
func TestTheWindowCallsTheCommandLineByItsOwnName(t *testing.T) {
	if request.Command != certdoctor.Name {
		t.Errorf("the window calls the command line %q, and it calls itself %q", request.Command, certdoctor.Name)
	}
	if file := strings.TrimSuffix(childprocess.File, ".exe"); file != certdoctor.Name {
		t.Errorf("the window runs %q beside itself, and the command line is %q", childprocess.File, certdoctor.Name)
	}
}

// copyFile copies from to to, for a program that has to stand beside another.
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
