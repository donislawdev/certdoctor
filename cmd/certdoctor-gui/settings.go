//go:build cgo

package main

import (
	"time"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// THE SETTINGS SCREEN (D32) is wired here, and what the settings do to the rest
// of the window. The rules - what may be kept, and how the file is read and
// written - are the settings package's, which knows neither the toolkit nor the
// disk.

// settingsQuiet is how long nothing has to be typed or pressed on the Settings
// screen before what was changed is written, and before a field says why it did
// not take what is in it. Shorter, and an address typed at an ordinary pace is
// called wrong after its first letters.
const settingsQuiet = time.Second

// settingsPlace is the Settings screen, built the first time it is shown.
type settingsPlace struct {
	page fyne.CanvasObject
	view *screens.SettingsView
	// folder is the folder asked for with Choose.
	folder *folderQuestion
	// assistants is the card about AI assistants (assistants.go).
	assistants *assistantsCard
	// refused is why a field does not keep what is typed in it, by the note
	// under it - said once the typing stops.
	refused map[*parts.FieldNote]settings.Refusal
	// clock waits settingsQuiet out, and is nil while nothing waits.
	clock *fyne.Animation
}

// showSettings shows the Settings screen as it was left, with what has changed
// under it since: a diagnosis may have ended and left an address to forget.
func (win *window) showSettings() {
	if win.settings.view == nil {
		win.buildSettings()
	}
	win.showKept()
	win.settings.assistants.show(true)
	v := win.settings.view
	win.show(win.settings.page, v.Links, v.Tabs, screens.PlaceSettings)
}

// showKept says on the Settings screen what the file and the memory of the
// window have come to.
func (win *window) showKept() {
	if v := win.settings.view; v != nil {
		v.ShowRemembered(win.keep.Remembers())
		v.ShowWrong(win.keep.Wrong())
	}
}

// buildSettings makes the Settings screen of the settings as they are and wires
// every control on it.
func (win *window) buildSettings() {
	title, why := win.keep.Wrong()
	page, v := screens.Settings(win.icon, win.version, screens.SettingsNow{
		Settings: win.keep.Settings, System: win.system, TheirScale: win.scale.theirs,
		At: win.keep.At(), Wrong: title, Why: why,
	})
	win.settings.page, win.settings.view = page, v
	win.settings.refused = map[*parts.FieldNote]settings.Refusal{}
	win.wireLook(v)
	win.wireDefaults(v)
	win.wireFolder(v)
	win.wireAssistants(v.Assistants)
	win.wireMemory(v)
}

// wireLook wires the language and the size of the text, which draw the window
// again.
func (win *window) wireLook(v *screens.SettingsView) {
	v.Language.OnChosen = func(i int) {
		win.keep.Language = screens.Languages()[i]
		win.changed()
		// A language this window does not have words in is not offered, so
		// this can fail only for the toolkit's own words, and the window's are
		// spoken by then.
		_ = speak(win.language())
		win.redraw()
	}
	if v.Text != nil {
		v.Text.OnChosen = func(i int) {
			win.keep.Text = settings.TextSizes[i]
			win.changed()
			win.rescale()
		}
	}
}

// wireDefaults wires what the options of a new diagnosis start with.
func (win *window) wireDefaults(v *screens.SettingsView) {
	for _, o := range request.Offered {
		win.wireDefault(v, o)
	}
}

func (win *window) wireDefault(v *screens.SettingsView, o request.Option) {
	if o.Control() == request.Tick {
		v.Ticked[o.Switch].OnChanged = func(on bool) { win.asDefault(func() { win.keep.Tick(o, on) }) }
		return
	}
	v.Typed[o.Switch].OnChanged = func(typed string) {
		win.asDefault(func() { win.took(v.OptionNotes[o.Switch], win.keep.Type(o, typed)) })
	}
}

// asDefault makes a change of what the options start with, and moves the form
// on Diagnose with it where the form still stands at what it started with.
func (win *window) asDefault(change func()) {
	before := win.keep.Start()
	change()
	win.form.SetOptions(win.form.Request().Following(before, win.keep.Start()))
	win.changed()
}

// wireFolder wires the folder reports are saved in, typed or chosen in the
// system's own window.
func (win *window) wireFolder(v *screens.SettingsView) {
	v.Folder.OnChanged = func(typed string) {
		win.took(v.FolderNote, win.keep.SaveTo(typed))
		win.changed()
	}
	q := &folderQuestion{win: win, field: v.Folder, button: v.Choose, title: words.T(words.SaveChooseTitle)}
	q.drawn = func() { v.ShowChoosing(q.asking()) }
	v.Choose.OnTapped = q.pressed
	win.settings.folder = q
}

// wireMemory wires what the window remembers on its own, and Forget.
func (win *window) wireMemory(v *screens.SettingsView) {
	v.KeepSize.OnChanged = func(on bool) {
		win.keep.KeepsSize(on)
		win.forgot = false
		win.changed()
	}
	v.KeepAddresses.OnChanged = func(on bool) {
		win.keep.KeepsAddresses(on)
		win.changed()
	}
	v.Forget.OnTapped = func() {
		win.keep.Forget()
		win.forgot = true
		win.changed()
		v.Forgot.Say(words.T(words.SettingsForgotten))
		// The button that had the keyboard can no longer be pressed.
		win.w.Canvas().Focus(v.KeepAddresses)
	}
}

// took notes why what was typed over note is not kept. That it is kept is
// shown at once, and that it is not once the typing stops.
func (win *window) took(note *parts.FieldNote, refused settings.Refusal) {
	if win.settings.refused[note] != settings.Kept && refused == settings.Kept {
		note.Clear()
	}
	win.settings.refused[note] = refused
}

// changed is a person having changed something on the Settings screen: it is
// written once they have stopped for settingsQuiet.
func (win *window) changed() {
	win.keep.Chose()
	win.showKept()
	win.settings.unwind()
	win.settings.clock = afterQuiet(win.settle)
	win.settings.clock.Start()
}

// afterQuiet is a clock, not started yet, that calls then once settingsQuiet
// has passed.
//
// Ticked by the toolkit from its own loop, as the running screen's clock is
// (window.go, begin), so nothing here runs beside it. The last tick of an
// animation is 1 (fyne v2.8.5, internal/animation/runner.go, tickAnimation).
func afterQuiet(then func()) *fyne.Animation {
	return &fyne.Animation{Duration: settingsQuiet, Curve: fyne.AnimationLinear, Tick: func(done float32) {
		if done == 1 {
			then()
		}
	}}
}

// unwind stops the clock of a change not written yet.
func (s *settingsPlace) unwind() {
	if s.clock != nil {
		s.clock.Stop()
		s.clock = nil
	}
}

// settle says what the fields did not take and writes what has changed.
func (win *window) settle() {
	win.settings.unwind()
	for note, refused := range win.settings.refused {
		if refused != settings.Kept {
			screens.ShowRefusal(note, refused)
		}
	}
	win.keepSettings()
}

// leaveSettings is the Settings screen being left for another place, or drawn
// again, or the window closing: nothing on it waits any longer.
func (win *window) leaveSettings() {
	v := win.settings.view
	if v == nil {
		return
	}
	win.settings.folder.stop()
	win.settings.assistants.leave()
	if win.settings.clock != nil {
		win.settle()
	}
	v.Forgot.Clear()
}

// keepSettings writes the settings that have changed, and shows what became of
// that and of what they change on the screen a diagnosis starts from.
func (win *window) keepSettings() {
	// Where the folder last saved to was kept before the settings had a file
	// (v0.4.0 and before). It is in the file now, so it goes from there.
	if win.keep.Save() && win.prefs.String(lastFolder) != "" {
		win.prefs.RemoveValue(lastFolder)
	}
	win.showKept()
	if (win.form.Recent != nil) != (len(win.keep.Addresses) > 0) || win.unread != win.keep.Unread() {
		win.buildStart(win.form.Request(), win.form.Options.Open())
	}
}

// size is the window as it stands, to open the next one at.
func (win *window) size() settings.Size {
	s := win.w.Canvas().Size()
	return settings.Size{Width: int(s.Width + 0.5), Height: int(s.Height + 0.5)}
}
