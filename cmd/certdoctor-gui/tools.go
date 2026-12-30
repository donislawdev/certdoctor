//go:build cgo

package main

import (
	"context"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
)

// THE WINDOW HAS THREE PLACES, Diagnose, Tools (D23) and Settings (D32), with
// the tabs between them on the bar of every screen. Each keeps its screen as it
// was left:
// a diagnosis that ends while Tools is shown lands on Diagnose without taking
// the window from under the person, and a tool's page keeps what was typed in
// it and its answer while a diagnosis is looked at (GUI rule 3).

// onScreen is a screen with what stands on its bar.
type onScreen struct {
	page  fyne.CanvasObject
	links []screens.Link
	tabs  *parts.Tabs
}

// steer wires the tabs of the screen shown: its own place chosen, a press on
// another going there.
func (win *window) steer(tabs *parts.Tabs, place int) {
	if tabs == nil {
		return
	}
	tabs.Reset(place)
	tabs.OnChosen = win.goTo
}

// showDiagnosis keeps a screen of a diagnosis and puts it in the window when
// Diagnose is the place shown, saying whether it did.
func (win *window) showDiagnosis(s onScreen) bool {
	win.diagnosis = s
	if win.place != screens.PlaceDiagnose {
		return false
	}
	win.show(s.page, s.links, s.tabs, screens.PlaceDiagnose)
	return true
}

// goTo shows the place i of the window, as it was left.
func (win *window) goTo(i int) {
	if win.place == screens.PlaceSettings {
		win.leaveSettings()
	}
	win.place = i
	switch i {
	case screens.PlaceTools:
		win.showTools()
		return
	case screens.PlaceSettings:
		win.showSettings()
		return
	}
	if win.showDiagnosis(win.diagnosis) && win.diagnosis.page == win.start {
		win.w.Canvas().Focus(win.form.Address)
	}
}

// toolsPlace is the Tools screen, built the first time it is shown, the run of
// each tool that is running, by tool, and what came of the last run of each
// whose answer is on its page - kept as the command line gave it, for a page
// drawn again (redraw.go).
type toolsPlace struct {
	page    fyne.CanvasObject
	view    *screens.ToolsView
	runs    map[string]*toolRun
	answers map[string]child.Process
}

// toolRun is one run of a tool, and how to end it.
type toolRun struct {
	stop context.CancelFunc
}

// end ends every tool's run - the window is closing.
func (t *toolsPlace) end() {
	for id, run := range t.runs {
		run.stop()
		delete(t.runs, id)
	}
}

// showTools shows the Tools screen, with the box of the tool shown ready to
// paste into.
func (win *window) showTools() {
	if win.tools.view == nil {
		win.buildTools()
	}
	v := win.tools.view
	win.show(win.tools.page, v.Links, v.Tabs, screens.PlaceTools)
	if p, ok := v.Pages[v.Shown()]; ok {
		win.w.Canvas().Focus(p.Inputs[p.Tool.Inputs[0].Name])
	}
}

// buildTools makes the Tools screen and wires every tool's page.
func (win *window) buildTools() {
	win.tools.page, win.tools.view = screens.Tools(win.icon, win.version)
	if win.tools.runs == nil {
		win.tools.runs, win.tools.answers = map[string]*toolRun{}, map[string]child.Process{}
	}
	for _, p := range win.tools.view.Pages {
		p.Run.OnTapped = func() { win.runTool(p) }
		p.Clear.OnTapped = func() { win.clearTool(p) }
		p.OnEdited = func() { win.toolReady(p) }
		win.toolReady(p)
	}
}

// toolReady lets a tool's action be pressed when every input it needs filled
// has something in it and the tool is not already reading.
func (win *window) toolReady(p *screens.ToolPage) {
	if p.Ready() && win.tools.runs[p.Tool.ID] == nil {
		p.Run.Enable()
		return
	}
	p.Run.Disable()
}

// runTool hands what is typed into a tool's page to the command line, the
// way a diagnosis is handed to it (ADR141 point 7), and shows the answer
// when it comes.
func (win *window) runTool(p *screens.ToolPage) {
	if !p.Ready() || win.tools.runs[p.Tool.ID] != nil {
		return
	}
	ctx, stop := context.WithTimeout(context.Background(), flow.ToolLimit)
	run := &toolRun{stop: stop}
	win.tools.runs[p.Tool.ID] = run
	delete(win.tools.answers, p.Tool.ID)
	p.ShowRunning()
	win.toolReady(p)
	win.wait(ctx, win.port, flow.ToolArgs(p.Tool.ID), flow.ToolInput(p.Tool.ID, p.Request()),
		func(proc child.Process) { win.toolAnswered(p.Tool.ID, run, proc) })
}

// toolAnswered shows what came of a run of the tool id on the page it has now,
// which may have been drawn again since the run began - unless the run is no
// longer the tool's, because Clear ended it.
func (win *window) toolAnswered(id string, run *toolRun, proc child.Process) {
	if win.tools.runs[id] != run {
		return
	}
	run.stop()
	delete(win.tools.runs, id)
	win.tools.answers[id] = proc
	p := win.tools.view.Pages[id]
	win.showAnswer(p, proc)
	win.toolReady(p)
}

// showAnswer shows what came of a run of p's tool on its page.
func (win *window) showAnswer(p *screens.ToolPage, proc child.Process) {
	a := flow.JudgeTool(p.Tool.ID, proc, win.version)
	switch {
	case a.Document != nil:
		p.ShowAnswer(*a.Document)
	case a.Refusal != "":
		p.ShowRefusal(a.Refusal)
	case a.Problem != nil:
		p.ShowProblem(a.Problem.Title, a.Problem.What, a.Problem.Todo, a.Problem.Printed)
	default:
		p.ShowReady()
	}
}

// clearTool empties a tool's page and ends its run, if it has one.
func (win *window) clearTool(p *screens.ToolPage) {
	if run := win.tools.runs[p.Tool.ID]; run != nil {
		run.stop()
		delete(win.tools.runs, p.Tool.ID)
	}
	delete(win.tools.answers, p.Tool.ID)
	p.ClearInputs()
	p.ShowReady()
	win.toolReady(p)
}
