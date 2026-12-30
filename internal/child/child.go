// Package child is one run of the command line as a process of its own, the
// way the two surfaces that start one see it: the window (ADR121) and the
// server for AI assistants (ADR195). It says what a run left behind and how
// much of it is kept, and starts nothing - internal/adapter/childprocess does.
package child

import (
	"time"

	"github.com/donislawdev/certdoctor/internal/core/switches"
)

// Process is what one run left behind.
type Process struct {
	// Program is the path that was run.
	Program string
	// Missing says nothing is at Program.
	Missing bool
	// StartFailed is why the system did not start Program, when something is
	// there and it was not started.
	StartFailed error
	// Out is standard output, at most MaxDocument bytes - and OutTooLong says
	// there was more.
	Out        []byte
	OutTooLong bool
	// Printed is standard error, at most MaxPrinted bytes - and PrintedTooLong
	// says there was more.
	Printed        []byte
	PrintedTooLong bool
	// Code is the exit code, negative when the process was ended by a signal
	// and gave none.
	Code int
	// Stopped is why the run's context ended before the process did: a
	// deadline of whoever started it, or their cancel.
	Stopped error
	// OldVariables says a variable of the account may have changed since the
	// program that started this one was started itself, without this run being
	// given the new value.
	OldVariables bool
}

// The most that is kept of what the command line writes. A report is tens
// of kilobytes - the three in internal/document/testdata are 50 to 60 - so 32 MiB is room
// for a machine with hundreds of stores and still a bound on memory for a
// program that writes without end. It is the command line's own bound on a
// saved report it reads with --from, declared once with the switches, so a
// report that was kept is one that can be handed back.
// Standard error carries a sentence, or a stack when something panicked, and
// its first lines are all that is shown.
const (
	MaxDocument = switches.MaxReport
	MaxPrinted  = 64 << 10
)

// Grace is how long after its own limit a run is left before it is stopped.
// The command line ends its layers within the limit and then only renders
// and writes, so a run still going half a minute later is not going to end -
// and without this a run whose limit was typed as an hour would hold the
// program that started it for ever if it hung. A judgement, not a
// measurement: the time the command line takes after its limit has not been
// measured.
const Grace = 30 * time.Second
