//go:build cgo

package main

import "github.com/go-gl/glfw/v3.4/glfw"

// THIS FILE IS ON A GUARD'S LIST - externalImportAllowlist, with ADR187 - and
// a file of its own for that reason: it holds the one question the window asks
// of the library under the toolkit.

// mainScreen is the main screen as the system describes it, and false when it
// cannot be read. Asked on the window's own thread, once the toolkit has shown
// a window: it starts the library when it creates its first one (fyne v2.8.5,
// internal/driver/glfw/driver.go, init).
//
// ASKED OF THE LIBRARY BECAUSE THE TOOLKIT DOES NOT SAY. It has the size of the
// screen for its own use, when it puts a window in the middle, and no call that
// hands it over.
//
// The library keeps an error nobody asked about and panics with it out of the
// next call, whoever makes it (go-gl/glfw v0.1.0-pre.2, v3.4/glfw/error.go,
// acceptError). An error left behind by something else is no reason to lose a
// window that opened, so here it means a screen nobody knows.
func mainScreen() (s screen, known bool) {
	defer func() {
		if recover() != nil {
			s, known = screen{}, false
		}
	}()
	m := glfw.GetPrimaryMonitor()
	if m == nil {
		return screen{}, false
	}
	mode := m.GetVideoMode()
	if mode == nil {
		return screen{}, false
	}
	x, y := m.GetPos()
	left, top, width, height := m.GetWorkarea()
	return screen{
		width: float32(mode.Width), height: float32(mode.Height),
		left: float32(left - x), top: float32(top - y),
		right:  float32(x + mode.Width - left - width),
		bottom: float32(y + mode.Height - top - height),
	}, true
}
