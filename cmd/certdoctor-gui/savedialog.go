//go:build cgo

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// lastFolder is the preference that keeps the folder a file was last saved
// to - a copy of the report or the authority's certificate: what the window
// keeps on disk besides a report, with its size (D21).
const lastFolder = "save.folder"

// saveMenu opens the formats Save report offers under its button, right edges
// in line, with the keyboard on the first. Escape puts it away and gives the
// keyboard back to the button.
func (win *window) saveMenu(button *parts.Button) {
	var pop *widget.PopUp
	menu, rows := parts.Menu(screens.SaveChoices(),
		func(i int) {
			pop.Hide()
			win.saveAs(request.SaveFormats[i])
		},
		func() {
			pop.Hide()
			win.w.Canvas().Focus(button)
		})
	pop = widget.NewPopUp(menu, win.w.Canvas())
	pop.ShowAtPosition(under(button, menu))
	win.w.Canvas().Focus(rows[0])
}

// saving is what a save dialog saves, as the window runs it: a copy of the
// report on the screen (reportCopy) or the authority's certificate
// (authority.go). The steps, the folder and the name are flow's and one for
// both - what differs is the run that writes the file and what follows it.
type saving interface {
	Step() flow.SaveStep
	Path() string
	Said() string
	Changed()
	// start is Save pressed with the folder and the name as they stand, at
	// now: the run that writes the file and what it reads on standard input,
	// or nothing to run.
	start(folder, name string, present func(string) bool, now time.Time) (flow.Run, []byte, bool)
	// finish takes what came of run id.
	finish(id int, p flow.Process)
	// progress is how far the run is at now, for a run that shows it - a
	// diagnosis does, the copy of a report the window holds does not.
	progress(now time.Time) (flow.Progress, bool)
	// cancel is Cancel pressed while the file is written.
	cancel()
	// written is what the window does once the file is there, and says
	// whether the dialog is put away with it.
	written(win *window) bool
}

// saveDialog is one save dialog standing over the report: what it saves, the
// view it is drawn with, and - while a run writes the file - the end of that
// run and the clock that moves its time.
type saveDialog struct {
	win    *window
	saving saving
	view   *screens.SaveView
	pop    *widget.PopUp
	stop   context.CancelFunc
	clock  *fyne.Animation
	// current is the run writing the file now, so the late answer of one
	// cancelled before it neither ends it nor is taken for its answer.
	current int
}

// saveAs opens the dialog for a copy of the report on the screen in format f:
// in the folder last saved to, under the name the run suggests, with that
// name chosen so typing replaces it.
func (win *window) saveAs(f request.Format) {
	o := win.flow.Outcome()
	content, view := screens.SaveDialog(screens.ReportCopy(f), win.startFolder(), flow.SuggestedName(o.Report.Target, f, win.flow.Began()))
	win.openSave(reportCopy{Save: flow.NewSave(f), document: o.Document}, content, view)
}

// openSave stands the dialog content draws over the report, wired to s.
func (win *window) openSave(s saving, content fyne.CanvasObject, view *screens.SaveView) {
	d := &saveDialog{win: win, saving: s, view: view}
	d.pop = widget.NewModalPopUp(content, win.w.Canvas())
	view.Folder.OnChanged = func(string) { d.changed() }
	view.Name.OnChanged = func(string) { d.changed() }
	view.Folder.OnSubmitted = func(string) { d.press() }
	view.Name.OnSubmitted = func(string) { d.press() }
	view.Choose.OnTapped = d.choose
	view.Cancel.OnTapped = d.cancel
	view.Save.OnTapped = d.press
	view.Close.OnTapped = d.close
	d.show()
	d.pop.Show()
	win.saving = d
	win.w.Canvas().Focus(view.Name)
	view.Name.TypedShortcut(&fyne.ShortcutSelectAll{})
}

// reportCopy is a copy of the report on the screen: the command line writes
// it from the report the window drew, handed to it on standard input, within
// flow.Grace - a run that writes a file it read a moment ago and is still
// going half a minute later is not going to end.
type reportCopy struct {
	*flow.Save
	document []byte
}

func (c reportCopy) start(folder, name string, present func(string) bool, now time.Time) (flow.Run, []byte, bool) {
	args := c.Press(folder, name, present)
	if args == nil {
		return flow.Run{}, nil, false
	}
	return flow.Run{Args: args, Deadline: now.Add(flow.Grace)}, c.document, true
}

func (c reportCopy) finish(_ int, p flow.Process)           { c.Finish(p) }
func (reportCopy) progress(time.Time) (flow.Progress, bool) { return flow.Progress{}, false }

// cancel is never asked of a copy: Cancel cannot be pressed while one is
// written.
func (reportCopy) cancel() {}

// written leaves the dialog up, saying where the copy is.
func (reportCopy) written(*window) bool { return false }

// startFolder is where the dialog opens: the folder a file was last saved
// to, or the person's home folder the first time. It is not looked at on
// disk - a folder gone since is said to be gone by the command line when it
// tries, in its own words.
func (win *window) startFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return win.prefs.StringWithFallback(lastFolder, home)
}

// changed is the folder or the name typed again.
func (d *saveDialog) changed() {
	d.saving.Changed()
	d.show()
}

// press is Save or Replace: flow says whether anything runs, and the command
// line writes the file - by its deadline, after which the run is ended.
func (d *saveDialog) press() {
	run, input, ok := d.saving.start(d.view.Folder.Text, d.view.Name.Text, d.win.present, d.win.now())
	if ok {
		ctx, stop := context.WithDeadline(context.Background(), run.Deadline)
		if run.Deadline.IsZero() {
			ctx, stop = context.WithCancel(context.Background())
		}
		d.stop, d.current = stop, run.ID
		if _, shown := d.saving.progress(d.win.now()); shown {
			// Ticked by the toolkit from its own loop, as the running
			// screen's clock is (window.go, begin).
			d.clock = &fyne.Animation{Duration: time.Second, RepeatCount: fyne.AnimationRepeatForever, Tick: func(float32) { d.show() }}
			d.clock.Start()
		}
		d.win.wait(ctx, d.win.port, run.Args, input, func(p flow.Process) { d.finish(run.ID, p) })
	}
	d.show()
}

// finish shows what came of run id, and keeps the file's folder for the next
// one once the file is there.
func (d *saveDialog) finish(id int, p flow.Process) {
	if id != d.current || d.saving.Step() != flow.SaveWriting {
		return
	}
	d.end()
	d.saving.finish(id, p)
	if d.saving.Step() == flow.SaveDone {
		d.win.prefs.SetString(lastFolder, filepath.Dir(d.saving.Path()))
		if d.saving.written(d.win) {
			d.close()
			return
		}
	}
	d.show()
}

// show draws the step the file is on, and fits the dialog round it - from its
// top, so the form a person is reading does not move.
func (d *saveDialog) show() {
	v := d.view
	switch d.saving.Step() {
	case flow.SaveAsking:
		v.Asking()
	case flow.SaveUnusable:
		v.Unusable(d.saving.Said())
	case flow.SaveTaken:
		v.Taken(filepath.Base(d.saving.Path()))
	case flow.SaveWriting:
		if p, shown := d.saving.progress(d.win.now()); shown {
			v.Running(p.Text, p.Share, p.Bounded)
		} else {
			v.Writing()
		}
	case flow.SaveFailed:
		v.Failed(d.saving.Said())
	case flow.SaveDone:
		v.Done(d.saving.Path())
		d.win.w.Canvas().Focus(v.Close)
	}
	v.SetReady(flow.SaveReady(v.Folder.Text, v.Name.Text))
	d.pop.Resize(d.pop.MinSize())
}

// choose opens the toolkit's folder dialog over this one, in the folder typed
// when it is a whole path, and puts the folder chosen into the field. The
// toolkit takes the words of its dialog from the system's language, so its
// title and its two buttons are given the window's.
func (d *saveDialog) choose() {
	fd := dialog.NewFolderOpen(func(u fyne.ListableURI, err error) {
		if err == nil && u != nil {
			d.view.Folder.SetText(filepath.FromSlash(u.Path()))
		}
	}, d.win.w)
	if folder := strings.TrimSpace(d.view.Folder.Text); filepath.IsAbs(folder) {
		if at, err := storage.ListerForURI(storage.NewFileURI(folder)); err == nil {
			fd.SetLocation(at)
		}
	}
	fd.SetTitleText(d.view.ChooseTitle())
	fd.SetConfirmText(words.T(words.SaveUseFolder))
	fd.SetDismissText(words.T(words.Cancel))
	// At the size look names. The toolkit opens its dialog at the least it
	// can be drawn in, and takes a size asked for before it is shown.
	fd.Resize(fyne.NewSize(look.ChooserWidth, look.ChooserHeight))
	fd.Show()
}

// cancel is Cancel: while a run writes the file, it ends the run and the
// dialog is back to its folder and name - otherwise the dialog is put away.
func (d *saveDialog) cancel() {
	if d.saving.Step() == flow.SaveWriting {
		d.end()
		d.saving.cancel()
		d.show()
		return
	}
	d.close()
}

// close puts the dialog away. Cancel and Close are the only ways out, and
// Close stands only once the file is written.
func (d *saveDialog) close() {
	d.end()
	d.pop.Hide()
	d.win.saving = nil
}

// end ends the run writing the file while there is one, releases its
// deadline once it has ended, and stops its clock.
func (d *saveDialog) end() {
	if d.clock != nil {
		d.clock.Stop()
		d.clock = nil
	}
	if d.stop != nil {
		d.stop()
		d.stop = nil
	}
}
