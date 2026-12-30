// Package childprocess runs the command line as a process of its own, for the
// two programs that ask it for a report: the window (ADR121) and the server for
// AI assistants, which is the command line itself (ADR195). A run that breaks,
// or that nothing can interrupt, then ends that process and not the program
// somebody is using.
//
// This file is one of the places in the program that start a process
// (execAllowlist in internal/guard/exec_test.go), and the only thing it starts
// is certdoctor from the folder of the running program, or that program itself
// (spawnsAllowed).
package childprocess

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
)

// StopWait is how long a run asked to stop is given before it is killed, and
// how long is waited for the streams of a run that ended to close. A program
// the command line started and that kept a copy of its streams would otherwise
// hold the answer until that program ended too.
const StopWait = 3 * time.Second

// Place says which file is the command line, seen from the running program.
type Place uint8

const (
	// Beside is the file called certdoctor in the folder of the running program.
	// It is where the window finds it.
	Beside Place = iota
	// Itself is the running program. It is what the command line answers, so a
	// person who called the file certdoctor-0.4 has a server that works.
	Itself
)

// Program is the command line, by the path the system answers for the running
// process and never through the search path (ADR121 point 1) - a certdoctor
// found on the search path is somebody else's program under our name. On macOS
// the folder is Contents/MacOS inside the bundle, where the release puts both
// programs.
func Program(at Place) (string, error) {
	exe, err := os.Executable()
	if err != nil || at == Itself {
		return exe, err
	}
	return filepath.Join(filepath.Dir(exe), File), nil
}

// Run starts the command line with args, waits for it, and answers what it
// left: what it wrote, kept up to a limit, what it printed, its exit code, and
// why it did not start when it did not.
//
// No window of its own on Windows - certdoctor is a console program, and
// started from a program without a console it would flash one (S29, measured
// 2026-11-03: with the flag neither it nor a console program it starts shows
// one). Its standard input is input, or nothing when that is nil, its
// environment is env, and a run whose context ends is asked to stop the way
// that system asks: an interrupt on Linux and macOS, which the command line
// answers by ending its own children (ADR114), and on Windows the end of the
// process, which its children outlive only until the fixed script each one runs
// is done (OBS197).
func Run(ctx context.Context, at Place, args []string, input []byte, env []string) child.Process {
	program, err := Program(at)
	if err != nil {
		return child.Process{Program: File, StartFailed: err}
	}
	out, printed := child.NewCapped(child.MaxDocument), child.NewCapped(child.MaxPrinted)
	// The program is the command line in this folder and the switches come from
	// one table (ADR121), so nothing a person typed chooses what runs.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, program, args...) //nolint:gosec // G702: as above, and the arguments go as a list, never through a shell
	cmd.Stdout, cmd.Stderr = out, printed
	cmd.Env = env
	if input != nil {
		// Through a pipe the toolchain fills and closes, so the command line
		// reads to the end of it - and a run that ends without reading all of
		// it is not an error of ours: os/exec drops the broken pipe then
		// (skipStdinCopyError, go1.27.3 exec_unix.go and exec_windows.go).
		cmd.Stdin = bytes.NewReader(input)
	}
	cmd.SysProcAttr = withoutConsole()
	cmd.Cancel = func() error { return askToStop(cmd.Process) }
	cmd.WaitDelay = StopWait
	err = cmd.Run()
	p := child.Process{
		Program: program,
		Out:     out.Bytes(), OutTooLong: out.Over(),
		Printed: printed.Bytes(), PrintedTooLong: printed.Over(),
		Stopped: ctx.Err(),
	}
	if cmd.ProcessState == nil {
		// It never ran. Nothing there and something the system would not start
		// are told apart, because the advice differs - put the program back,
		// against look at what is there.
		p.Missing = errors.Is(err, fs.ErrNotExist)
		if !p.Missing {
			p.StartFailed = err
		}
		return p
	}
	p.Code = cmd.ProcessState.ExitCode()
	return p
}
