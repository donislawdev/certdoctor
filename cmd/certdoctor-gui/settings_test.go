//go:build cgo

package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// inMemory is a settings file kept in memory: what it holds, nothing for no
// file, and what stands in the way of writing it.
type inMemory struct {
	data   []byte
	taken  error
	writes int
}

func (m *inMemory) Path() string { return "the settings file" }

func (m *inMemory) Read() ([]byte, error) {
	if m.data == nil {
		return nil, fs.ErrNotExist
	}
	return m.data, nil
}

func (m *inMemory) Write(data []byte) error {
	if m.taken != nil {
		return m.taken
	}
	m.data = data
	m.writes++
	return nil
}

// held is the settings the file holds.
func (m *inMemory) held(t *testing.T) settings.Settings {
	t.Helper()
	s, refused, err := settings.Decode(m.data)
	if err != nil || len(refused) != 0 {
		t.Fatalf("the file holds %q: %v, refused %q", m.data, err, refused)
	}
	return s
}

// testSetup is a window started with no settings kept, in English.
func testSetup() setup { return setupOver(&inMemory{}) }

func setupOver(disk settings.Disk) setup {
	return setup{keep: settings.Open(disk, ""), system: words.English, consent: consentNowhere()}
}

// consentNowhere is a file with what assistants may do that is not there and
// cannot be written: a test about something else never reaches the real one.
func consentNowhere() consent.Store {
	return consent.At("", func(string, []byte) error { return errors.New("this test keeps no permission") }, func(string) bool { return false })
}

// onSettings is a window with its Settings screen shown, over a file in
// memory. The test driver runs an animation to its end at once, so what a
// person waits a second for has happened when a change returns.
func onSettings(t *testing.T) (*window, *held, *inMemory) {
	t.Helper()
	win, h, _ := testWindow(t)
	disk := &inMemory{}
	win.setup = setupOver(disk)
	win.diagnosis.tabs.Choose(screens.PlaceSettings)
	if win.place != screens.PlaceSettings || !showsText(win.w.Content(), words.T(words.SettingsLead)) {
		t.Fatal("the Settings tab did not show the Settings screen")
	}
	return win, h, disk
}

// pacOption is the option that takes an address.
func pacOption(t *testing.T) request.Option {
	t.Helper()
	for _, o := range request.Offered {
		if o.Control() == request.Line {
			return o
		}
	}
	t.Fatal("no option takes a line")
	return request.Option{}
}

// TestEveryControlOnSettingsIsKept changes each control the way a person does
// and reads what the file then holds. A control wired to nothing, or to the
// setting beside it, looks the same on the screen.
func TestEveryControlOnSettingsIsKept(t *testing.T) {
	folder := t.TempDir()
	for name, c := range map[string]struct {
		change func(*screens.SettingsView)
		kept   func(settings.Settings) bool
	}{
		"text": {func(v *screens.SettingsView) { v.Text.Choose(2) },
			func(s settings.Settings) bool { return s.Text == settings.TextSizes[2] }},
		"window size": {func(v *screens.SettingsView) { v.KeepSize.SetChecked(false) },
			func(s settings.Settings) bool { return !s.KeepSize }},
		"PAC": {func(v *screens.SettingsView) { v.Typed["pac-url"].SetText("http://proxy.example/a.pac") },
			func(s settings.Settings) bool { return s.Typed["pac-url"] == "http://proxy.example/a.pac" }},
		"limit": {func(v *screens.SettingsView) { v.Typed["timeout"].SetText("90") },
			func(s settings.Settings) bool { return s.Typed["timeout"] == "90" && s.Typed["probe-timeout"] == "" }},
		"layer limit": {func(v *screens.SettingsView) { v.Typed["probe-timeout"].SetText("20") },
			func(s settings.Settings) bool { return s.Typed["probe-timeout"] == "20" && s.Typed["timeout"] == "" }},
		"mask names": {func(v *screens.SettingsView) { v.Ticked["redact"].SetChecked(true) },
			func(s settings.Settings) bool { return s.Ticked["redact"] }},
		"folder": {func(v *screens.SettingsView) { v.Folder.SetText(folder) },
			func(s settings.Settings) bool { return s.Folder == folder }},
		"addresses": {func(v *screens.SettingsView) { v.KeepAddresses.SetChecked(true) },
			func(s settings.Settings) bool { return s.KeepAddresses }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(scaleVariable, "")
			win, _, disk := onSettings(t)
			if c.kept(settings.Default()) {
				t.Fatal("the setting stands as the test wants it before anything is changed")
			}
			c.change(win.settings.view)
			if !c.kept(win.keep.Settings) || !c.kept(disk.held(t)) {
				t.Errorf("the window holds %+v and the file %s", win.keep.Settings, disk.data)
			}
		})
	}
}

// TestWhatAFieldDoesNotTakeIsSaidUnderIt - a value refused is not in the file,
// the field says why, and the hint is back once the value is right.
func TestWhatAFieldDoesNotTakeIsSaidUnderIt(t *testing.T) {
	win, _, disk := onSettings(t)
	v, o := win.settings.view, pacOption(t)
	note := v.OptionNotes[o.Switch]
	v.Typed[o.Switch].SetText("http://jdoe:secret@proxy.example/a.pac")
	if !note.Refused() || !drawsText(note, words.T(words.SettingsPassword)) {
		t.Error("an address with a password in it is not refused under the field")
	}
	if disk.data != nil && disk.held(t).Typed[o.Switch] != "" || win.form.Typed[o.Switch].Text != "" {
		t.Errorf("a refused address reached the file %s or the form %q", disk.data, win.form.Typed[o.Switch].Text)
	}
	v.Typed[o.Switch].SetText("http://proxy.example/a.pac")
	if note.Refused() || drawsText(note, words.T(words.SettingsPassword)) {
		t.Error("the refusal stands under a value that is kept")
	}
	v.Folder.SetText("reports")
	if !v.FolderNote.Refused() || win.keep.Folder != "" {
		t.Errorf("a folder that is not a whole path is kept as %q", win.keep.Folder)
	}
}

// TestADefaultMovesTheFormThatStandsAtTheOldOne - the form on Diagnose takes a
// default changed on Settings, and keeps what a person typed there for one
// run.
func TestADefaultMovesTheFormThatStandsAtTheOldOne(t *testing.T) {
	win, _, _ := onSettings(t)
	win.form.Address.SetText("https://example.com")
	win.form.Typed["probe-timeout"].SetText("5")
	v := win.settings.view
	v.Typed["timeout"].SetText("90")
	v.Typed["probe-timeout"].SetText("20")
	v.Ticked["redact"].SetChecked(true)
	r := win.form.Request()
	if r.Address != "https://example.com" || r.Typed["timeout"] != "90" || r.Typed["probe-timeout"] != "5" || !r.Ticked["redact"] {
		t.Errorf("the form holds %+v", r)
	}
	v.Typed["timeout"].SetText("")
	v.Ticked["redact"].SetChecked(false)
	if r = win.form.Request(); r.Typed["timeout"] != "" || r.Ticked["redact"] {
		t.Errorf("the form keeps a default taken back: %+v", r)
	}
}

// TestTheAddressesDiagnosedAreOfferedInTheField - not before a person asks
// for it, after a run that gave a report, by the button in the field with the
// pointer and with the keyboard - and no longer once they are forgotten.
func TestTheAddressesDiagnosedAreOfferedInTheField(t *testing.T) {
	win, h, disk := onSettings(t)
	run := func(address string, p child.Process) {
		t.Helper()
		win.back()
		win.form.Address.SetText(address)
		win.diagnose()
		h.runs[len(h.runs)-1].done(p)
	}
	good := child.Process{Out: exampleReport(t), Code: 4}
	run("https://first.example", good)
	if win.form.Recent != nil || len(win.keep.Addresses) != 0 {
		t.Fatal("an address was kept before anybody asked for it")
	}

	win.settings.view.KeepAddresses.SetChecked(true)
	run("https://jdoe:secret@second.example:8443/path?q=1", good)
	run("https://trouble.example", child.Process{Missing: true})
	run("https://third.example", good)
	if got := disk.held(t).Addresses; len(got) != 2 || got[0] != "https://third.example" {
		t.Fatalf("the file holds the addresses %q", got)
	}
	if win.settings.view.Forget.Disabled() {
		t.Error("Forget cannot be pressed with addresses kept, the run having ended while Settings was shown")
	}

	win.goTo(screens.PlaceDiagnose)
	win.back()
	win.w.Canvas().Focus(win.form.Address)
	win.w.Canvas().FocusNext()
	if win.w.Canvas().Focused() != fyne.Focusable(win.form.Recent) {
		t.Fatalf("Tab in the address field goes to %v, want Recent", win.w.Canvas().Focused())
	}
	win.form.Recent.TypedKey(&fyne.KeyEvent{Name: fyne.KeySpace})
	win.w.Canvas().Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyDown})
	win.w.Canvas().Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
	if win.form.Address.Text != "https://second.example:8443" || win.w.Canvas().Focused() != fyne.Focusable(win.form.Address) {
		t.Errorf("the second address chosen left %q in the field and the keyboard on %v", win.form.Address.Text, win.w.Canvas().Focused())
	}
	if win.flow.Phase() == flow.Running {
		t.Error("choosing an address started a run")
	}

	win.goTo(screens.PlaceSettings)
	win.settings.view.Forget.Tapped(nil)
	if win.form.Recent != nil || win.form.Address.Text != "https://second.example:8443" || len(disk.held(t).Addresses) != 0 {
		t.Errorf("after Forget the button is %v, the field %q, the file %s", win.form.Recent, win.form.Address.Text, disk.data)
	}
	if !win.settings.view.Forget.Disabled() || !drawsText(win.settings.view.Forgot, words.T(words.SettingsForgotten)) {
		t.Error("Forget does not say it is done")
	}
}

// TestTheWindowKeepsTheSizeItIsClosedAt - when that is wanted, and when it was
// not just told to forget it.
func TestTheWindowKeepsTheSizeItIsClosedAt(t *testing.T) {
	for name, c := range map[string]struct {
		before func(*window)
		kept   bool
	}{
		"as it starts":       {func(*window) {}, true},
		"size not kept":      {func(w *window) { w.settings.view.KeepSize.SetChecked(false) }, false},
		"forgotten":          {func(w *window) { w.settings.view.Forget.OnTapped() }, false},
		"forgotten, then on": {func(w *window) { w.settings.view.Forget.OnTapped(); toggle(w.settings.view) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			win, _, disk := onSettings(t)
			win.w.Resize(fyne.NewSize(1300, 900))
			c.before(win)
			win.closed()
			held := settings.Default()
			if disk.data != nil {
				held = disk.held(t)
			}
			if want := (settings.Size{Width: 1300, Height: 900}); (held.Size == want) != c.kept {
				t.Errorf("the file holds the size %+v, kept wanted %v", held.Size, c.kept)
			}
			writes := disk.writes
			win.closed()
			if disk.writes != writes {
				t.Error("the window closed twice wrote its settings twice")
			}
		})
	}
}

func toggle(v *screens.SettingsView) {
	v.KeepSize.SetChecked(false)
	v.KeepSize.SetChecked(true)
}

// TestSettingsThatCouldNotBeReadAreSaidAndNotWrittenOver - the first screen
// says where to look, the file outlives a window that only closed, and a
// change made on Settings replaces it and takes both sentences away.
func TestSettingsThatCouldNotBeReadAreSaidAndNotWrittenOver(t *testing.T) {
	const damaged = "{ not settings"
	win, _, _ := testWindow(t)
	disk := &inMemory{data: []byte(damaged)}
	win.setup = setupOver(disk)
	win.buildStart(win.form.Request(), false)
	win.showStart()
	if !showsText(win.w.Content(), words.T(words.SettingsSeeThere)) {
		t.Error("the first screen does not say the settings could not be used")
	}
	win.closed()
	if string(disk.data) != damaged {
		t.Fatalf("closing the window wrote over a file it could not read: %s", disk.data)
	}
	win.goTo(screens.PlaceSettings)
	if !showsText(win.w.Content(), words.T(words.SettingsDamaged)) {
		t.Error("Settings does not say the file could not be read")
	}
	win.settings.view.Ticked["redact"].SetChecked(true)
	if !disk.held(t).Ticked["redact"] || showsText(win.w.Content(), words.T(words.SettingsDamaged)) {
		t.Errorf("after a change the file holds %s", disk.data)
	}
	win.goTo(screens.PlaceDiagnose)
	if showsText(win.w.Content(), words.T(words.SettingsSeeThere)) {
		t.Error("the first screen still says the settings could not be used")
	}
}

// TestSettingsNotSavedAreSaidAtOnce - and no longer once they are.
func TestSettingsNotSavedAreSaidAtOnce(t *testing.T) {
	win, _, disk := onSettings(t)
	disk.taken = errors.New("the disk is full")
	win.settings.view.Ticked["redact"].SetChecked(true)
	if !showsText(win.w.Content(), words.T(words.SettingsNotSaved)) {
		t.Error("nothing says the settings were not saved")
	}
	disk.taken = nil
	win.settings.view.Ticked["redact"].SetChecked(false)
	if showsText(win.w.Content(), words.T(words.SettingsNotSaved)) {
		t.Error("the screen still says the settings were not saved")
	}
}

// TestTheFolderOfTheVersionBeforeIsTakenOverOnce - a window that kept the
// folder last saved to before it had a settings file goes on from there, and
// the old place is empty once the file holds it.
func TestTheFolderOfTheVersionBeforeIsTakenOverOnce(t *testing.T) {
	win, _, _ := testWindow(t)
	folder := t.TempDir()
	win.prefs.SetString(lastFolder, folder)
	disk := &inMemory{taken: errors.New("not now")}
	win.keep = settings.Open(disk, win.prefs.String(lastFolder))
	if win.startFolder() != folder {
		t.Errorf("a save dialog opens in %q, want %q", win.startFolder(), folder)
	}
	win.keepSettings()
	if win.prefs.String(lastFolder) != folder {
		t.Fatal("the folder went from its old place before it was written to the new one")
	}
	disk.taken = nil
	win.keepSettings()
	if disk.held(t).LastFolder != folder || win.prefs.String(lastFolder) != "" {
		t.Errorf("the file holds %s and the old place %q", disk.data, win.prefs.String(lastFolder))
	}
}

// TestTheFolderForReportsIsChosenInTheSystemsWindow - Choose on Settings asks
// as Choose of the save dialog does, can be stopped by the same button, and
// stops by itself when the screen is left.
func TestTheFolderForReportsIsChosenInTheSystemsWindow(t *testing.T) {
	win, _, _ := onSettings(t)
	s := &system{}
	win.ask = s.ask
	v := win.settings.view
	press := func() { v.Choose.Tapped(nil) }

	press()
	if s.times != 1 || !v.Folder.Disabled() || v.Choose.Label != words.T(words.Cancel) || !drawsText(v.FolderNote, words.T(words.SaveChoosingWhat)) {
		t.Fatalf("Choose asked %d time(s) and left the screen without saying it waits", s.times)
	}
	chosen := filepath.Join(t.TempDir(), "reports")
	s.done(chooser.Answer{Path: chosen})
	if v.Folder.Text != chosen || win.keep.Folder != chosen || v.Folder.Disabled() || v.Choose.Label != words.T(words.SaveChoose) {
		t.Errorf("the folder chosen left %q in the field, %q kept, the button saying %q", v.Folder.Text, win.keep.Folder, v.Choose.Label)
	}
	if win.startFolder() != chosen {
		t.Errorf("a save dialog opens in %q, want the folder chosen", win.startFolder())
	}

	press()
	press()
	if s.asked.Err() == nil || v.Folder.Disabled() {
		t.Error("Cancel left the system asked")
	}
	press()
	v.Tabs.Choose(screens.PlaceTools)
	if s.asked.Err() == nil || v.Folder.Disabled() {
		t.Error("leaving Settings left the system asked")
	}
	s.done(chooser.Answer{Path: t.TempDir()})
	if v.Folder.Text != chosen {
		t.Error("an answer to a question nobody is asking any more changed the folder")
	}
}

// TestTheMenuOfAddressesStandsInsideTheWindow - the menu hangs from the right
// end of a field in the middle of the window, so no address it offers starts
// outside it.
func TestTheMenuOfAddressesStandsInsideTheWindow(t *testing.T) {
	win, _, _ := onSettings(t)
	win.keep.KeepsAddresses(true)
	win.keep.Settings.Diagnosed("https://a-rather-long-name-of-a-host-nobody-types-twice.department.corp.example:8443")
	win.keepSettings()
	win.goTo(screens.PlaceDiagnose)
	win.form.Recent.Tapped(nil)
	row, ok := win.w.Canvas().Focused().(*parts.Pressable)
	if !ok {
		t.Fatal("the menu opened without the keyboard on its first address")
	}
	at := fyne.CurrentApp().Driver().AbsolutePositionForObject(row)
	if at.X < 0 || at.X+row.Size().Width > win.w.Canvas().Size().Width || row.Size().Width <= 0 {
		t.Errorf("the address stands at %v, %v wide, in a window %v wide", at.X, row.Size().Width, win.w.Canvas().Size().Width)
	}
}
