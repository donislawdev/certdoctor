//go:build cgo

package main

import (
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
)

// saveAuthority opens the dialog for the authority's certificate of the
// report on the screen (ADR166 point 4): in the folder a file was last saved
// to, under the name flow suggests, with that name chosen so typing replaces
// it. Nothing opens when the report is no longer offered it.
func (win *window) saveAuthority() {
	a := win.flow.Authority()
	if a == nil {
		return
	}
	content, view := screens.SaveDialog(screens.AuthorityCertificate(), win.startFolder(), flow.AuthorityName(win.flow.Outcome().Report.Target))
	win.openSave(authorityCopy{a}, content, view)
}

// authorityCopy is the authority's certificate as a save dialog writes it: a
// run of the diagnosis again, with --save-ca, whose report takes the place of
// the one on the screen once the file is there.
type authorityCopy struct {
	*flow.Authority
}

func (a authorityCopy) start(folder, name string, present func(string) bool, now time.Time) (flow.Run, []byte, bool) {
	run, ok := a.Press(folder, name, present, now)
	return run, nil, ok
}

func (a authorityCopy) finish(id int, p child.Process) { a.Finish(id, p) }

func (a authorityCopy) progress(now time.Time) (flow.Progress, bool) { return a.Progress(now), true }

func (a authorityCopy) cancel() { a.Cancel() }

// written puts the report of the run that saved the file on the screen, with
// the file in its commands, and the dialog away.
func (a authorityCopy) written(win *window) bool {
	if win.flow.Adopt(a.Authority) {
		win.showReport(win.flow.Outcome().Open)
	}
	return true
}
