//go:build cgo

package main

import (
	"context"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// folderQuestion is a folder asked for in the system's own folder window
// (ADR178), over this one: for a file being saved, and for the folder reports
// are saved in, on the Settings screen. field is what the folder chosen goes
// into, and button what asks. drawn is called when the question has been put
// and when it has ended, for whoever asks to say so on the screen.
type folderQuestion struct {
	win    *window
	field  *widget.Entry
	button *parts.Button
	title  string
	drawn  func()
	// leave ends the question, and is nil while none is put.
	leave context.CancelFunc
}

// asking says whether the system is being asked now.
func (q *folderQuestion) asking() bool { return q.leave != nil }

// ask puts the question, starting in the folder typed. A question already put
// is not put again: whoever asks says that it waits, and lets nothing be used
// meanwhile but what stops the waiting.
func (q *folderQuestion) ask() {
	if q.asking() {
		return
	}
	asked, leave := context.WithCancel(context.Background())
	q.leave = leave
	q.drawn()
	q.win.ask(asked, chooser.Question{Parent: nativeWindow(q.win.w), Title: q.title, In: q.field.Text},
		func(answer chooser.Answer) {
			// Stopped, or the window closed: the answer is to a question nobody
			// is asking any more.
			if asked.Err() == nil {
				q.answered(answer)
			}
		})
}

// pressed is the button that asks: it puts the question, or stops the one that
// waits.
func (q *folderQuestion) pressed() {
	if q.asking() {
		q.stop()
		return
	}
	q.ask()
}

// answered puts the folder chosen into the field and gives the keyboard back to
// the button that asked, where it was. A question the system did not answer is
// asked again in the toolkit's dialog, and a person who changed their mind
// finds everything as they left it.
func (q *folderQuestion) answered(answer chooser.Answer) {
	q.stop()
	q.win.w.Canvas().Focus(q.button)
	if answer.Unanswered {
		q.askHere()
		return
	}
	if answer.Path != "" {
		q.field.SetText(answer.Path)
	}
}

// stop ends the question while there is one.
func (q *folderQuestion) stop() {
	if q.leave != nil {
		q.leave()
		q.leave = nil
		q.drawn()
	}
}

// askHere opens the toolkit's folder dialog over this window, for a system
// that showed none of its own, in the folder typed when there is one, and puts
// the folder chosen into the field. The toolkit has words of its own for its
// dialog, so its title and its two buttons are given the window's.
func (q *folderQuestion) askHere() {
	fd := dialog.NewFolderOpen(func(u fyne.ListableURI, err error) {
		if err == nil && u != nil {
			q.field.SetText(filepath.FromSlash(u.Path()))
		}
	}, q.win.w)
	if _, at := folderTyped(q.field.Text); at != nil {
		fd.SetLocation(at)
	}
	fd.SetTitleText(q.title)
	fd.SetConfirmText(words.T(words.SaveUseFolder))
	fd.SetDismissText(words.T(words.Cancel))
	// At the size look names. The toolkit opens its dialog at the least it
	// can be drawn in, and takes a size asked for before it is shown.
	fd.Resize(fyne.NewSize(look.ChooserWidth, look.ChooserHeight))
	fd.Show()
}

// folderTyped is the folder typed, as a path and as the toolkit's dialog takes
// it, when it is a whole path to a folder that is there - and nothing
// otherwise, so a folder window starts where its system chooses rather than
// nowhere.
func folderTyped(typed string) (string, fyne.ListableURI) {
	folder := strings.TrimSpace(typed)
	if !filepath.IsAbs(folder) {
		return "", nil
	}
	at, err := storage.ListerForURI(storage.NewFileURI(folder))
	if err != nil {
		return "", nil
	}
	return folder, at
}

// nativeWindow is w as its system names it, for the system's folder window to
// stand over: a window handle on Windows, an X11 window on Linux. Zero on
// macOS, on Wayland and under the toolkit's test driver, where the question is
// asked without one.
func nativeWindow(w fyne.Window) uintptr {
	native, ok := w.(driver.NativeWindow)
	if !ok {
		return 0
	}
	var handle uintptr
	native.RunNative(func(context any) {
		switch c := context.(type) {
		case driver.WindowsWindowContext:
			handle = c.HWND
		case driver.X11WindowContext:
			handle = c.WindowHandle
		}
	})
	return handle
}
