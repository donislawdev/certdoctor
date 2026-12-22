// Package chooser asks the system's own folder window for a folder: the one
// every other program on that computer opens to choose one (ADR178).
//
// It knows the system and nothing of the toolkit. The window says what it asks
// for, puts the answer into the field that asked, and opens the toolkit's own
// folder dialog when the system does not answer. The question and its answer
// are the same on every system, in this file. How one is asked is not, so each
// system has a file of its own, and a system with none answers every question
// with Unanswered.
//
//   - Windows: the dialog of File Explorer, asked through COM without any C
//     (dialog_windows.go).
//   - macOS: the open panel of AppKit, which is offered in Objective-C alone
//     (panel_darwin.go).
//   - Linux: the folder window of the desktop - GNOME's, KDE's or another - asked
//     over the session bus, a socket of this computer (portal_linux.go).
//
// Ported from TestingFilesGenerator, another program of the same author under
// the same licence, and cut to folders: this window opens no file.
package chooser

// Question is one question to the system: which folder.
type Question struct {
	// Parent is the window the folder window stands over, as the system names
	// it: a window handle on Windows, an X11 window on Linux. Zero stands it
	// over no window. macOS is given none, because its panel holds the thread
	// that draws until it is closed.
	Parent uintptr
	// Title says what the folder is for, in the window's words. The rest of the
	// folder window speaks the system's language, as it does for every program.
	Title string
	// In is the folder to start in, one that is there. Empty starts where the
	// system chooses.
	In string
}

// Answer is what came of a question. The zero value is a person who changed
// their mind.
type Answer struct {
	// Path is the folder chosen, or nothing when the person closed the folder
	// window without choosing one.
	Path string
	// Unanswered says the system showed no folder window, ended the question
	// without a person, or answered with a place that has no path on this
	// computer. Whoever asked asks another way.
	Unanswered bool
}
