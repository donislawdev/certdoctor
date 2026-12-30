package flow

import (
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// Authority is the authority's certificate being saved from the report on the
// screen - ADR166 point 4. The command line saves it, in a run of the same
// request again with --save-ca, because only a run holds the certificate a
// store here trusts: the document does not carry it. Its report then takes the
// place of the one on the screen, with the file in its commands. The window's
// dialog draws it and asks nothing of its own (GUI rule 15).
type Authority struct {
	destination
	request request.Request
	version string
	began   time.Time
	outcome Outcome
	// runs counts the runs started and the one cancelled, so the answer of a
	// run cancelled is not taken for the answer of the run after it.
	runs int
}

// Authority is the certificate of the report on the screen to save, or nil
// when the window does not offer it: there is no report, or no command in it
// waits for the file a store here could give (document.Report.AuthorityToSave).
func (f *Flow) Authority() *Authority {
	if f.phase != Reported || !f.outcome.Report.AuthorityToSave() {
		return nil
	}
	return &Authority{destination: destination{ending: request.AuthorityEnding}, request: f.request, version: f.version}
}

// Press is Save - or Replace - pressed with the folder and the name as they
// stand, at now. It answers the run to start, and whether there is one (aim
// says when there is not). The run is the report's own request again, with
// its limit and the window's grace after it, as Begin gives a run.
func (a *Authority) Press(folder, name string, present func(path string) bool, now time.Time) (Run, bool) {
	if !a.aim(folder, name, present) {
		return Run{}, false
	}
	a.began = now
	a.runs++
	run := Run{ID: a.runs, Args: a.request.AuthorityArgs(a.path)}
	if limit := a.request.Limit(); limit > 0 {
		run.Deadline = now.Add(time.Duration(limit*float64(time.Second)) + child.Grace)
	}
	return run, true
}

// Progress is how far the run saving the certificate is at now, as the
// running screen says it of a diagnosis - it is one.
func (a *Authority) Progress(now time.Time) Progress {
	return progressOf(now.Sub(a.began).Seconds(), a.request.Limit())
}

// Cancel is Cancel pressed while the run is going: the dialog is back to its
// folder and name, to try again or to close. The run's answer, when it comes,
// is not taken.
func (a *Authority) Cancel() {
	if a.step == SaveWriting {
		a.runs++
		a.step, a.said = SaveAsking, ""
	}
}

// Finish takes what came of run id - nothing of a run that is not the last
// one started, or that was cancelled. Only a run that wrote the file is Done,
// with its report to show: one that wrote none says why in the dialog, and
// the report on the screen stays.
//
// A run that could not write the file it chose ends with IO, as --out does,
// after it has written its report (cmd/certdoctor/cli.go) - so that code with
// a document is read for the trust layer's note rather than judged as a run
// whose code its report does not match.
func (a *Authority) Finish(id int, p child.Process) {
	if id != a.runs || a.step != SaveWriting {
		return
	}
	if p.Code == int(exitcode.IO) && len(p.Out) > 0 {
		if r, err := document.Decode(p.Out); err == nil && r.Unsaved != "" {
			a.step, a.said = SaveFailed, words.Sentence(r.Unsaved)
			return
		}
	}
	o := judge(p, a.version, a.request.Limit())
	switch {
	case o.Trouble != nil:
		a.step, a.said = SaveFailed, troubled(*o.Trouble, p)
	case o.Report.Unsaved != "":
		a.step, a.said = SaveFailed, words.Sentence(o.Report.Unsaved)
	default:
		o.Saved = a.path
		a.step, a.outcome = SaveDone, o
	}
}

// troubled is why a run that was to save the certificate left no report to
// show, in a sentence: the command line's own refusal when it refused - a file
// that is not one certificate, a path its commands cannot carry - and what
// the trouble screen would say of anything else.
func troubled(t Trouble, p child.Process) string {
	if t.Kind == Refused {
		if said := firstSentence(p.Printed); said != "" {
			return said
		}
		return words.T(words.RefusedTitle) + "."
	}
	return t.Sentences().What
}

// Adopt puts the report of a run that saved the certificate in the place of
// the one on the screen, and says whether it did. The request stays the
// report's own, without --save-ca: Run again runs the diagnosis, and a person
// asks for the file again with the button. It is compared with the run the
// report on the screen was compared with, and the next run is compared with it.
func (f *Flow) Adopt(a *Authority) bool {
	if a == nil || a.step != SaveDone || f.phase != Reported {
		return false
	}
	f.outcome, f.began = a.outcome, a.began
	f.last = &finished{f.request, f.began, f.outcome.Report}
	return true
}

// authorityWord is the part of a suggested name that says what the file holds.
const authorityWord = "authority"

// AuthorityName is what the certificate a report on target saves is called
// before a person names it: the program, the host and what the file holds -
// certdoctor-example.com-authority.pem. No time in it, unlike a copy of the
// report: the file is the authority, the same whichever run saved it, and the
// command line replaces a file that is one certificate.
func AuthorityName(target string) string {
	parts := []string{request.Command}
	if host := nameOf(target); host != "" {
		parts = append(parts, host)
	}
	return strings.Join(append(parts, authorityWord), "-") + request.AuthorityEnding
}
