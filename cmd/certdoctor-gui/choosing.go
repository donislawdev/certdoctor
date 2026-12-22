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

	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// choose asks for the folder in the system's own folder window (ADR178), over
// this one and starting in the folder typed. The save dialog says so and waits:
// its fields and its buttons cannot be used until an answer comes, so a second
// question cannot be asked - all but Cancel, which stops waiting.
func (d *saveDialog) choose() {
	asked, leave := context.WithCancel(context.Background())
	d.leave = leave
	d.show()
	d.win.ask(asked, chooser.Question{Parent: nativeWindow(d.win.w), Title: d.view.ChooseTitle(), In: d.view.Folder.Text},
		func(answer chooser.Answer) {
			// Cancel was pressed, or the window closed: the answer is to a
			// question nobody is asking any more.
			if asked.Err() == nil {
				d.chosen(answer)
			}
		})
}

// chosen puts the folder chosen into the field and gives the keyboard back to
// Choose, where it was. A question the system did not answer is asked again in
// the toolkit's dialog, and a person who changed their mind finds the dialog
// as they left it.
func (d *saveDialog) chosen(answer chooser.Answer) {
	d.stopAsking()
	d.show()
	d.win.w.Canvas().Focus(d.view.Choose)
	if answer.Unanswered {
		d.chooseHere()
		return
	}
	if answer.Path != "" {
		d.view.Folder.SetText(answer.Path)
	}
}

// stopAsking ends the question to the system while there is one.
func (d *saveDialog) stopAsking() {
	if d.leave != nil {
		d.leave()
		d.leave = nil
	}
}

// chooseHere opens the toolkit's folder dialog over this one, for a system
// that showed none of its own, in the folder typed when there is one, and puts
// the folder chosen into the field. The toolkit takes the words of its dialog
// from the system's language, so its title and its two buttons are given the
// window's.
func (d *saveDialog) chooseHere() {
	fd := dialog.NewFolderOpen(func(u fyne.ListableURI, err error) {
		if err == nil && u != nil {
			d.view.Folder.SetText(filepath.FromSlash(u.Path()))
		}
	}, d.win.w)
	if _, at := folderTyped(d.view.Folder.Text); at != nil {
		fd.SetLocation(at)
	}
	fd.SetTitleText(d.view.ChooseTitle())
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
