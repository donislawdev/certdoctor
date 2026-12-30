//go:build cgo

package main

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/lang"

	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// setup is what a window starts with besides its version: the settings a
// person chose, and what this start of the program knows that they give way
// to.
type setup struct {
	keep *settings.Keeping
	// consent is the file with what AI assistants may do on this account
	// (ADR195), which the certdoctor command reads and writes too.
	consent consent.Store
	// system is the language the window speaks when it follows the system.
	system words.Language
	scale  textScale
	// software says the window is drawn by the software renderer shipped
	// beside it (ADR125 point 2).
	software bool
	// screen describes the screen the window opens on, and is nil where there
	// is none to ask about.
	screen func() (screen, bool)
}

// setUp reads the settings of the program a and puts them in force before
// anything of the window is drawn. Settings that cannot be read are no reason
// to give no window: it starts with the defaults, and says so on its screens.
func setUp(a fyne.App, software bool, errOut io.Writer) setup {
	s := setup{
		keep:     settings.Open(settingsFileOf(a), a.Preferences().String(lastFolder)),
		consent:  consentOf(),
		system:   words.ForSystem(string(lang.SystemLocale())),
		scale:    scaleFound(),
		software: software,
		screen:   mainScreen,
	}
	// A failure costs the words their language and not the window, so it is
	// said and the window opens.
	if err := speak(s.language()); err != nil {
		fmt.Fprintf(errOut, words.T(words.ToolkitOwnLanguage)+"\n", err)
	}
	s.scale.set(s.keep.Text)
	return s
}

// language is the language to speak: the one chosen, or the system's.
func (s setup) language() words.Language {
	if s.keep.Language != "" {
		return s.keep.Language
	}
	return s.system
}

// place gives the window w its size - the one it was closed at, or the usual
// one - in the middle of the screen. Whether the screen has room for it is
// known once the window is shown, and keepOnScreen sees to that.
func (s setup) place(w fyne.Window) {
	size := s.scale.within(fyne.NewSize(look.WindowWidth, look.WindowHeight), s.keep.Text)
	if kept := s.keep.Size; s.keep.KeepSize && kept != (settings.Size{}) {
		size = fyne.NewSize(float32(kept.Width), float32(kept.Height))
	}
	w.Resize(size)
	w.CenterOnScreen()
}

// scaleVariable is where the toolkit reads the size a person wants everything
// drawn at, before its own settings (fyne v2.8.5, internal/driver/glfw/scale.go,
// userScale). It reads it again after every change of its settings, which is
// how a size chosen on the Settings screen reaches a window already open.
const scaleVariable = "FYNE_SCALE"

// textScale is the size of the text as the window sets it. theirs says the
// person set the size outside the window, which then stays as they set it.
type textScale struct{ theirs bool }

// scaleFound is what this start of the program finds. Asked once and first,
// because from then on the variable may be the window's own.
func scaleFound() textScale { return textScale{theirs: os.Getenv(scaleVariable) != ""} }

// set makes the text percent of its usual size, from the next change of the
// toolkit's settings on - and the usual size leaves the toolkit as the system
// started it. A size somebody chose for every program of this toolkit counts
// too: ours is that many percent of theirs.
func (s textScale) set(percent int) {
	if s.theirs {
		return
	}
	// Neither call can fail for this name and these values: what fails is an
	// empty name, or a nought or an equals sign in one (go1.27.5, os/env.go).
	if percent == settings.TextSizes[0] {
		_ = os.Unsetenv(scaleVariable)
		return
	}
	whole := float32(1)
	if everywhere := fyne.CurrentApp().Settings().Scale(); everywhere > 0 {
		whole = everywhere
	}
	_ = os.Setenv(scaleVariable, strconv.FormatFloat(float64(whole)*float64(percent)/100, 'f', 3, 64))
}

// handingBack is try with the variable first as this process found it. The
// second process reads the settings itself, and a size of ours handed to it
// would look like one the person set outside the window.
func (s textScale) handingBack(try func() (int, error)) func() (int, error) {
	return func() (int, error) {
		s.set(settings.TextSizes[0])
		return try()
	}
}

// within is a size that takes the room usual takes at the usual size of text,
// once the text is percent of it - and never less than the window may be made,
// so with large text it takes more room rather than cutting a screen off.
func (s textScale) within(usual fyne.Size, percent int) fyne.Size {
	if s.theirs {
		return usual
	}
	part := float32(settings.TextSizes[0]) / float32(percent)
	return fyne.NewSize(max(usual.Width*part, look.WindowMinWidth), max(usual.Height*part, look.WindowMinHeight))
}

// rescale draws the open window with the text at the size the settings now
// say, in as much of the screen as it takes already. The toolkit would keep
// what the window shows and grow the window with the text, past the edge of a
// small screen.
func (win *window) rescale() {
	c := win.w.Canvas()
	was, size := c.Scale(), c.Size()
	win.scale.set(win.keep.Text)
	// The toolkit asks for the scale again after a change of its settings, and
	// this is one: the same theme once more.
	fyne.CurrentApp().Settings().SetTheme(look.Theme())
	part := was / c.Scale()
	win.redraw()
	win.w.Resize(fyne.NewSize(max(size.Width*part, look.WindowMinWidth), max(size.Height*part, look.WindowMinHeight)))
}
