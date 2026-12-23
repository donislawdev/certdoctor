//go:build cgo

package main

import (
	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/look"
)

// screen is a screen in its own units: how large it is, and how much of each
// edge the system keeps for itself - a task bar, a menu bar, a dock.
type screen struct {
	width, height            float32
	left, top, right, bottom float32
}

// room is the most the content of a window may take, in the toolkit's units at
// scale, for the whole window to stand in the middle of the screen: its title
// bar where a person can take hold of it, and nothing of it under what the
// system keeps an edge for. In the middle both sides are the same, so the wider
// of the two edges counts twice.
func (s screen) room(scale float32) fyne.Size {
	above := s.top + look.TitleBarRoom*scale
	return fyne.NewSize(
		(s.width-2*max(s.left, s.right))/scale,
		(s.height-2*max(above, s.bottom))/scale,
	)
}

// keepOnScreen makes a window just shown no larger than its screen has room
// for, and puts it back in the middle when it was. A window that fits is left
// alone, and so is one on a screen nobody can describe.
//
// A SIZE KEPT MAY BE TOO LARGE FOR THE SCREEN IT OPENS ON. It may be from a
// larger one, and it may be that of a window closed while it was maximised: the
// toolkit does not say that a window is, so what is kept is a size as large as
// the screen. Opened as it was, that window stood 48 units past the bottom of
// the screen with nothing to press that would bring it back (measured
// 2026-12-23 on Windows Server 2025, and on Windows only). The usual size is too
// large as well on a screen 768 units high.
//
// AFTER THE WINDOW IS SHOWN, because the toolkit works the scale of a window out
// when it creates one, and the screen is measured in units before that scale.
func (s setup) keepOnScreen(w fyne.Window) {
	if s.screen == nil {
		return
	}
	on, known := s.screen()
	if !known {
		return
	}
	size, most := w.Canvas().Size(), on.room(w.Canvas().Scale())
	fits := fyne.NewSize(
		max(min(size.Width, most.Width), look.WindowMinWidth),
		max(min(size.Height, most.Height), look.WindowMinHeight),
	)
	if fits.Width >= size.Width && fits.Height >= size.Height {
		return
	}
	w.Resize(fits)
	w.CenterOnScreen()
}
