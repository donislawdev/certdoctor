//go:build cgo

package main

import (
	"context"
	"net/url"
	"slices"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
)

// window is the window between runs: the screen it shows and which button
// leads where. Wiring only - the state and its rules are flow's, which knows
// no toolkit and is checked without a window (GUI rule 15).
type window struct {
	w       fyne.Window
	icon    fyne.Resource
	version string
	flow    *flow.Flow
	port    flow.Port
	// wait runs a request beside the toolkit's loop and hands its answer back
	// on the loop - waitFor in the program, a call in place in a test.
	wait func(ctx context.Context, port flow.Port, args []string, input []byte, done func(child.Process))
	now  func() time.Time
	// present says whether a file stands at a path - the question Save report
	// asks before it replaces one (saving.go in the program).
	present func(path string) bool
	// setup is what the window started with: its settings among it, which it
	// keeps up to date and writes (settings.go). forgot says the person had
	// this window forget its size, so it is not kept when it closes.
	setup
	forgot bool
	// prefs is where the toolkit kept the folder a report was last saved to
	// before the settings had a file.
	prefs fyne.Preferences
	// browse hands a page to the browser beside the toolkit's loop and what
	// came of it back on the loop - openBeside in the program.
	browse func(u *url.URL, done func(error))
	// ask puts a question to the system's own folder window beside the
	// toolkit's loop and its answer back on the loop - askBeside in the
	// program, an answer in place in a test.
	ask func(asked context.Context, question chooser.Question, done func(chooser.Answer))
	// links are the links on the bar of the screen the window shows, the
	// ones a page that did not open is said under - and notice is what was
	// said last, so a second page that did not open replaces it rather than
	// standing on it.
	links  []screens.Link
	notice *widget.PopUp

	// The start screen is kept and shown again, so what was typed in it stays
	// through a run, a report and a trouble (GUI rule 3). unread says it was
	// built saying that something is wrong with the settings.
	start  fyne.CanvasObject
	form   *screens.StartForm
	unread bool

	// While a run is running: how to end it, the clock that moves its time
	// on the screen, and that screen.
	stop    context.CancelFunc
	clock   *fyne.Animation
	running *screens.RunningView
	// report is the report on the screen, once there has been one.
	report *screens.ReportView

	// The save dialog while it stands over the report - Save report's, or the
	// authority's certificate's.
	saving *saveDialog
	// copying is the text being made for the clipboard, or nil (ticket.go).
	copying *copying

	// place is the place of the window shown (screens.Places), and diagnosis
	// the screen of a diagnosis as it was last left - kept while another place
	// is shown, so a run that ends there lands on Diagnose without taking the
	// window from under the person (tools.go).
	place     int
	diagnosis onScreen
	tools     toolsPlace
	settings  settingsPlace
}

// newWindow wires the window of version into w, starting with what s says.
func newWindow(w fyne.Window, icon fyne.Resource, version string, s setup, port flow.Port) *window {
	win := &window{w: w, icon: icon, version: version, flow: flow.New(version), port: port, wait: waitFor, now: time.Now,
		present: present, setup: s, prefs: fyne.CurrentApp().Preferences(), browse: openBeside, ask: askBeside}
	// The options put away: most runs need only the address, and the fold
	// says in one line which are set.
	win.buildStart(s.keep.Start(), false)
	w.SetOnClosed(win.closed)
	// And when the program is ended without its window being closed, as Quit in
	// the menu of a Mac does.
	fyne.CurrentApp().Lifecycle().SetOnStopped(win.closed)
	return win
}

// buildStart makes the start screen with r in its form and its options open or
// put away, in the place of the one before it.
func (win *window) buildStart(r request.Request, options bool) {
	was := win.start
	win.unread = win.keep.Unread()
	win.start, win.form = screens.Start(win.icon, win.version, screens.Opening{
		Form: r, Options: options, Recent: len(win.keep.Addresses) > 0, Software: win.software, Unread: win.unread})
	win.form.Diagnose.OnTapped = win.diagnose
	win.form.Address.OnSubmitted = func(string) { win.diagnose() }
	win.form.Address.OnChanged = func(string) { win.ready() }
	if win.form.Recent != nil {
		win.form.Recent.OnTapped = win.recent
	}
	win.ready()
	if win.diagnosis.page == was {
		win.diagnosis = onScreen{win.start, win.form.Links, win.form.Tabs}
	}
}

// recent opens the addresses kept under their button. The one chosen goes into
// the field, and Diagnose is still the person's to press.
func (win *window) recent() {
	kept := slices.Clone(win.keep.Addresses)
	items := make([]parts.MenuItem, len(kept))
	for i, address := range kept {
		items[i].Name = address
	}
	win.menu(win.form.Recent, items, func(i int) {
		win.form.Address.SetText(kept[i])
		win.w.Canvas().Focus(win.form.Address)
		win.form.Address.TypedKey(&fyne.KeyEvent{Name: fyne.KeyEnd})
	})
}

// closed is the window closing: the run and a file being saved are ended, so
// neither is left writing into a window that is gone, and what the window
// keeps is written. Asked twice, it does nothing the second time.
func (win *window) closed() {
	win.quiet()
	win.leaveCopying()
	win.tools.end()
	if win.saving != nil {
		win.saving.end()
	}
	win.leaveSettings()
	if !win.forgot {
		win.keep.Closed(win.size())
	}
	win.keep.Save()
}

// ready lets Diagnose be pressed only when there is an address to diagnose.
func (win *window) ready() {
	if win.form.Request().Ready() {
		win.form.Diagnose.Enable()
		return
	}
	win.form.Diagnose.Disable()
}

// show puts a screen in the window, held no smaller than the window may be
// made (GUI rule 21), with the links on its bar leading out. Every screen
// comes through here, so no screen's GitHub or Donate is left pressing
// nothing.
func (win *window) show(o fyne.CanvasObject, links []screens.Link, tabs *parts.Tabs, place int) {
	win.leaveCopying()
	win.lead(links)
	win.steer(tabs, place)
	win.w.SetContent(parts.AtLeast(look.WindowMinWidth, look.WindowMinHeight, o))
}

// under is where a pop-up holding content stands below anchor: right edges
// in line and a tight gap between - the place of the Save report menu and of
// what is said under a link at the end of the bar.
func under(anchor, content fyne.CanvasObject) fyne.Position {
	at := fyne.CurrentApp().Driver().AbsolutePositionForObject(anchor)
	return fyne.NewPos(at.X+anchor.Size().Width-content.MinSize().Width, at.Y+anchor.Size().Height+look.GapTight)
}

// showStart shows the form as it was left, with the address ready to type in.
func (win *window) showStart() {
	if win.showDiagnosis(onScreen{win.start, win.form.Links, win.form.Tabs}) {
		win.w.Canvas().Focus(win.form.Address)
	}
}

// diagnose starts a run of what the form says, when there is an address and
// no run is running.
func (win *window) diagnose() {
	r := win.form.Request()
	if !r.Ready() || win.flow.Phase() == flow.Running {
		return
	}
	win.begin(win.flow.Begin(r, win.now()))
}

// contextFor is the context a run of the command line goes in: until the run's
// deadline when it has one, and until it is stopped otherwise.
//
// The deadline is turned into the time left until it, counted on the
// window's clock, rather than handed over as an instant: a context counts on
// the system's clock, and the window's is its own - a test's stands still on
// a day in the past, where an instant would end every run before it began.
func (win *window) contextFor(run flow.Run) (context.Context, context.CancelFunc) {
	if run.Deadline.IsZero() {
		return context.WithCancel(context.Background())
	}
	return context.WithTimeout(context.Background(), run.Deadline.Sub(win.now()))
}

// again runs the last request again, as it was asked for.
func (win *window) again() { win.begin(win.flow.Again(win.now())) }

// begin shows the running screen and hands the run to the command line. The
// run ends at its deadline when it has one: the window's own, after the
// limit and child.Grace, for a program beside it that does not end.
func (win *window) begin(run flow.Run) {
	ctx, stop := win.contextFor(run)
	win.stop = stop
	win.showRunning()
	// Ticked by the toolkit from its own loop before each frame, so the clock
	// needs no goroutine of ours (fyne v2.8.5, internal/driver/glfw/loop.go,
	// TickAnimations) - and what it sets changes once a second.
	win.clock = &fyne.Animation{Duration: time.Second, RepeatCount: fyne.AnimationRepeatForever, Tick: func(float32) { win.tick() }}
	win.clock.Start()
	win.wait(ctx, win.port, run.Args, nil, func(p child.Process) { win.finish(run.ID, p) })
}

// showRunning shows the run under way, with the time it has taken.
func (win *window) showRunning() {
	page, view := screens.Running(win.icon, win.version, win.flow.Request().Address)
	view.Cancel.OnTapped = win.cancel
	win.running = view
	win.tick()
	win.showDiagnosis(onScreen{page, view.Links, view.Tabs})
}

// tick sets the time the running run has taken.
func (win *window) tick() {
	p := win.flow.Progress(win.now())
	win.running.Show(p.Text, p.Share, p.Bounded)
}

// finish shows what came of run id: its report, or the trouble that stood in
// the way. The answer of a run that is no longer the one running is dropped.
func (win *window) finish(id int, p child.Process) {
	if !win.flow.Finish(id, p) {
		return
	}
	win.quiet()
	if win.flow.Phase() == flow.Troubled {
		win.showTrouble()
		return
	}
	// An address is kept once a run of it gave a report, so one mistyped is
	// not offered back.
	if win.keep.Diagnosed(win.flow.Request().Address) {
		win.keepSettings()
	}
	win.showReport(win.flow.Outcome().Open)
}

// showTrouble shows what stood in the way of the last run.
func (win *window) showTrouble() {
	s := win.flow.Outcome().Trouble.Sentences()
	page, trouble := screens.Trouble(win.icon, win.version, s.Title, s.What, s.Todo, s.Printed)
	trouble.Back.OnTapped = win.back
	win.showDiagnosis(onScreen{page, trouble.Links, trouble.Tabs})
}

// showReport shows the report of the last run - the one it made, or the one
// that saved the authority's certificate after it - with layer chosen.
func (win *window) showReport(layer int) {
	o := win.flow.Outcome()
	page, act := screens.Report(win.icon, o.Report, layer, -1,
		screens.Authority{Offered: win.flow.Authority() != nil, Saved: o.Saved}, win.flow.Changes())
	win.report = act
	act.New.OnTapped = win.back
	act.Again.OnTapped = win.again
	// A copy is written by the command line, from the report it wrote, read
	// back with --from (ADR121 (c)) - the window renders no page itself.
	act.Save.OnTapped = func() { win.saveMenu(act.Save) }
	act.Ticket.OnTapped = func() { win.copyTicket(act.Ticket) }
	if act.SaveAuthority != nil {
		act.SaveAuthority.OnTapped = win.saveAuthority
	}
	win.showDiagnosis(onScreen{page, act.Links, act.Tabs})
}

// cancel ends the running run and goes back to the form as it was.
func (win *window) cancel() {
	if win.flow.Cancel() {
		win.quiet()
		win.showStart()
	}
}

// back leaves a report or a trouble for the form.
func (win *window) back() {
	win.flow.Back()
	win.showStart()
}

// quiet stops the clock and ends the run's context - which stops the command
// line when it is still running, and releases the deadline when it is not.
func (win *window) quiet() {
	if win.clock != nil {
		win.clock.Stop()
		win.clock = nil
	}
	if win.stop != nil {
		win.stop()
		win.stop = nil
	}
}
