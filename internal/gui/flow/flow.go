// Package flow is the window's run of the command line, from the request to
// the answer, without the toolkit (GUI rule 15): what the window asks the
// command line, which screen it is on, and what came of a run - a report to
// draw, or the trouble that stood in the way - so all of it can be read and
// checked without a window.
//
// It knows the report only through document, the request only through request,
// and the command line's exit codes through their frozen table (ADR3) - the
// third contract of the command line the window may name, by the owner's
// decision of 2026-11-09, so that a refusal of the options and a run that
// broke are told apart without a second copy of the codes.
package flow

import (
	"context"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/request"
)

// Port runs the command line with args and answers what came of it (ADR121
// point 2). input is what the run reads on standard input - the report the
// window drew, when Save report hands it back with --from - and nil for
// nothing. The one implementation today starts certdoctor beside the window
// as a child process (internal/adapter/childprocess). An engine run inside
// the window would be a second implementation of this, not a change to the
// screens.
type Port interface {
	Run(ctx context.Context, args []string, input []byte) child.Process
}

// Phase is the screen the window is on.
type Phase int

// The four screens of a run.
const (
	Starting Phase = iota
	Running
	Reported
	Troubled
)

// Run is one run as the window starts it.
type Run struct {
	// ID tells this run's answer from the answer of one cancelled before it.
	ID   int
	Args []string
	// Deadline is when the window stops the run itself, or zero when the run
	// has no limit.
	Deadline time.Time
}

// Flow is the window's state between runs.
type Flow struct {
	version string
	phase   Phase
	id      int
	began   time.Time
	request request.Request
	outcome Outcome
	// last is the last run that made a report, kept through one that made none
	// - cancelled, or stopped by a trouble - and before is the one the report
	// on the screen is compared with, or nil.
	last, before *finished
}

// finished is a run that made a report, kept for the next one to be compared
// with. In memory only: the window writes no report it was not asked to save.
type finished struct {
	request request.Request
	began   time.Time
	report  document.Report
}

// New is the flow of a window of version, the version a report has to carry
// to be drawn (ADR121 point 1).
func New(version string) *Flow { return &Flow{version: version} }

// Phase is the screen the window is on.
func (f *Flow) Phase() Phase { return f.phase }

// Request is what the last run was asked for.
func (f *Flow) Request() request.Request { return f.request }

// Outcome is what came of the last run that ended.
func (f *Flow) Outcome() Outcome { return f.outcome }

// Limit is the time the running run is drawn against, in seconds - zero for
// no limit.
func (f *Flow) Limit() float64 { return f.request.Limit() }

// Elapsed is the time the running run has taken, in seconds.
func (f *Flow) Elapsed(now time.Time) float64 { return now.Sub(f.began).Seconds() }

// Began is when the last run began, by the window's clock.
func (f *Flow) Began() time.Time { return f.began }

// Begin starts a run of r.
func (f *Flow) Begin(r request.Request, now time.Time) Run {
	f.id++
	f.phase, f.began, f.request, f.outcome = Running, now, r, Outcome{}
	run := Run{ID: f.id, Args: r.Args()}
	if limit := r.Limit(); limit > 0 {
		run.Deadline = now.Add(time.Duration(limit*float64(time.Second)) + child.Grace)
	}
	return run
}

// Again starts the last run again, as it was asked for.
func (f *Flow) Again(now time.Time) Run { return f.Begin(f.request, now) }

// Finish takes the answer of run id. An answer of a run that is no longer the
// one running - cancelled, or followed by another - is dropped, and Finish
// says whether it was taken.
func (f *Flow) Finish(id int, p child.Process) bool {
	if f.phase != Running || id != f.id {
		return false
	}
	f.outcome = judge(p, f.version, f.request.Limit())
	if f.outcome.Trouble != nil {
		f.phase = Troubled
		return true
	}
	f.phase, f.before = Reported, nil
	// Only a run of the same request: with another address or another option
	// the difference would be the request's, not this machine's.
	if f.last != nil && f.last.request.Same(f.request) {
		f.before = f.last
	}
	f.last = &finished{f.request, f.began, f.outcome.Report}
	return true
}

// Changes is what differs in the report on the screen from the run before it
// of the same request, or nil when there was none.
func (f *Flow) Changes() *document.Changes {
	if f.phase != Reported || f.before == nil {
		return nil
	}
	c := document.Compare(f.before.report, f.outcome.Report)
	c.Then, c.Now = f.before.began, f.began
	if c.Variable == document.ForAccount && !f.outcome.OldVariables {
		// The run had what the command set, so one that was run did not help,
		// and there is nothing to advise about checking it.
		c.Variable = document.NoVariable
	}
	return &c
}

// Cancel leaves the running run for the start screen, with the form as it
// was. Its answer, when it comes, is dropped. It says whether there was a run
// to leave.
func (f *Flow) Cancel() bool {
	if f.phase != Running {
		return false
	}
	f.phase = Starting
	return true
}

// Back leaves a report or a trouble for the start screen.
func (f *Flow) Back() {
	if f.phase == Reported || f.phase == Troubled {
		f.phase = Starting
	}
}
