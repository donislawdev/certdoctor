//go:build cgo

package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// pressTicket presses Copy for a ticket on the report on the screen, and answers
// the run it started.
func pressTicket(t *testing.T, win *window, h *held) heldRun {
	t.Helper()
	before := len(h.runs)
	win.report.Ticket.OnTapped()
	if len(h.runs) != before+1 {
		t.Fatalf("a press of Copy for a ticket started %d runs, want one", len(h.runs)-before)
	}
	return h.runs[before]
}

// TestCopyForATicketCopiesWhatTheCommandLineWrites - the command line is given
// the report on the screen and no address, so it diagnoses nothing, and what it
// writes is on the clipboard. A second press while it writes starts nothing.
func TestCopyForATicketCopiesWhatTheCommandLineWrites(t *testing.T) {
	win, h := reported(t)
	run := pressTicket(t, win, h)
	if !slices.Equal(run.args, request.TicketArgs()) || !bytes.Equal(run.input, exampleReport(t)) {
		t.Fatalf("the run is %v over %d bytes, want %v over the report on the screen", run.args, len(run.input), request.TicketArgs())
	}
	if !endsIn(run.ctx, child.Grace) {
		t.Errorf("the run has no deadline of %s", child.Grace)
	}
	button := win.report.Ticket
	if button.Label != words.T(words.Copying) {
		t.Errorf("while the text is made the button says %q", button.Label)
	}
	if button.OnTapped(); len(h.runs) != 2 {
		t.Errorf("a second press started another run: %d, want the diagnosis and one text", len(h.runs))
	}

	// The toolkit's test driver runs an animation to its end at once, so the
	// button is past Copied already - parts looks at it in between.
	run.done(child.Process{Out: []byte("**FAIL** - for a ticket")})
	if got := fyne.CurrentApp().Clipboard().Content(); got != "**FAIL** - for a ticket" || button.Label != words.T(words.CopyTicket) {
		t.Errorf("the clipboard holds %q and the button says %q", got, button.Label)
	}
	if run.ctx.Err() == nil {
		t.Error("the context of a run that ended is still held")
	}
	pressTicket(t, win, h)
}

// TestATextThatDidNotComeIsSaidUnderItsButton - what was on the clipboard stays,
// and the window says why nothing new is there.
func TestATextThatDidNotComeIsSaidUnderItsButton(t *testing.T) {
	win, h := reported(t)
	fyne.CurrentApp().Clipboard().SetContent("the person's own")
	for range 2 {
		pressTicket(t, win, h).done(child.Process{Code: 3, Printed: []byte("certdoctor: no such format")})
		if got := fyne.CurrentApp().Clipboard().Content(); got != "the person's own" {
			t.Fatalf("the clipboard holds %q", got)
		}
		if win.notice == nil || !win.notice.Visible() || !showsText(win.notice.Content, words.T(words.TicketFailed)) ||
			!showsText(win.notice.Content, "No such format.") {
			t.Fatal("nothing says why there is no text")
		}
		if win.report.Ticket.Label != words.T(words.CopyTicket) {
			t.Errorf("the button says %q", win.report.Ticket.Label)
		}
	}
}

// TestLeavingTheReportDropsItsText - by any way out of it, the end of the window
// among them: the run is ended, and an answer that comes later does not take the
// place of what the person has copied since.
func TestLeavingTheReportDropsItsText(t *testing.T) {
	for name, leave := range map[string]func(*window){
		"New target":       func(win *window) { win.report.New.OnTapped() },
		"Run again":        func(win *window) { win.report.Again.OnTapped() },
		"another place":    func(win *window) { win.report.Tabs.Choose(1) },
		"the window's end": (*window).closed,
	} {
		win, h := reported(t)
		run, button := pressTicket(t, win, h), win.report.Ticket
		leave(win)
		if !errors.Is(run.ctx.Err(), context.Canceled) {
			t.Errorf("%s: the run goes on", name)
		}
		fyne.CurrentApp().Clipboard().SetContent("copied since")
		run.done(child.Process{Out: []byte("too late")})
		if got := fyne.CurrentApp().Clipboard().Content(); got != "copied since" || strings.Contains(button.Label, words.T(words.Copied)) {
			t.Errorf("%s: the clipboard holds %q and the button says %q", name, got, button.Label)
		}
	}
}
