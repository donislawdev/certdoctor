//go:build cgo

package main

import (
	"github.com/donislawdev/certdoctor/internal/gui/flow"
)

// THE SCREENS ARE DRAWN AGAIN when the language or the size of the text is
// changed on the Settings screen: words on a screen are drawn once, in the
// language spoken then. What a person did in the window stays - what they
// typed, what they chose, the answers they got and a run under way (GUI
// rule 3).

// redraw draws every screen of the window again and shows Settings, which is
// the one place it is asked from.
func (win *window) redraw() {
	if win.notice != nil {
		win.notice.Hide()
	}
	win.buildStart(win.form.Request(), win.form.Options.Open())
	switch win.flow.Phase() {
	case flow.Running:
		win.showRunning()
	case flow.Reported:
		win.showReport(win.report.Chosen())
	case flow.Troubled:
		win.showTrouble()
	case flow.Starting:
		// the start screen, just built
	}
	win.redrawTools()
	win.redrawSettings()
}

// redrawTools builds the Tools screen again, when it was built: the search and
// the tool shown, what is typed into every tool, and the answer of each.
func (win *window) redrawTools() {
	old := win.tools.view
	if old == nil {
		return
	}
	win.buildTools()
	v := win.tools.view
	v.List.Choose(old.Shown())
	v.List.Search.SetText(old.List.Search.Text)
	for id, p := range v.Pages {
		for name, box := range old.Pages[id].Inputs {
			p.Inputs[name].SetText(box.Text)
		}
		answer, answered := win.tools.answers[id]
		switch {
		case win.tools.runs[id] != nil:
			p.ShowRunning()
		case answered:
			win.showAnswer(p, answer)
		}
		win.toolReady(p)
	}
}

// redrawSettings builds the Settings screen again and shows it where it stood:
// scrolled as it was, with what a field did not take still in it, and the
// keyboard on the choice just made when it was made with the keyboard.
func (win *window) redrawSettings() {
	old := win.settings.view
	at := old.Page.Offset
	holder := win.w.Canvas().Focused()
	win.settings.folder.stop()
	card := win.settings.assistants
	card.question.stop()
	card.unwind()
	win.buildSettings()
	v := win.settings.view
	for name, box := range old.Typed {
		if v.Typed[name].Text != box.Text {
			v.Typed[name].SetText(box.Text)
		}
	}
	if v.Folder.Text != old.Folder.Text {
		v.Folder.SetText(old.Folder.Text)
	}
	win.showSettings()
	win.settings.assistants.follow(card)
	v.Page.ScrollToOffset(at)
	switch {
	case holder == nil:
		// chosen with the pointer
	case old.Language.Holds(holder):
		v.Language.Focus(win.w.Canvas())
	case old.Text != nil && old.Text.Holds(holder):
		v.Text.Focus(win.w.Canvas())
	}
}
