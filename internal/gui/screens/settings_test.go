package screens

import (
	"slices"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// longFile is a settings file further down than any this window makes, with a
// name longer than the card is wide.
const longFile = `C:\Users\jdoe\AppData\Roaming\fyne\` +
	`a-folder-with-a-name-that-keeps-going-and-going-without-a-single-space-to-break-at\dev.donislaw.certdoctor\settings.json`

// settingsScreens is Settings as it opens, and with everything it can say said
// at once: a file it could not read, a value refused in every field, a folder
// being chosen, and a text size set outside the window.
func settingsScreens(ic fyne.Resource) []screen {
	return []screen{
		{"settings", func() fyne.CanvasObject {
			o, _ := Settings(ic, "0.1.0", SettingsNow{Settings: settings.Default(), System: words.English, At: longFile})
			return o
		}},
		{"settings with everything wrong", func() fyne.CanvasObject {
			o, v := Settings(ic, "0.1.0", SettingsNow{Settings: settings.Default(), System: words.Polish, At: longFile,
				TheirScale: true, Wrong: words.T(words.SettingsDamaged), Why: longPrinted})
			for _, field := range v.OptionNotes {
				ShowRefusal(field, settings.MayHoldPassword)
			}
			v.ShowChoosing(true)
			v.Forgot.Say(words.T(words.SettingsForgotten))
			return o
		}},
	}
}

// TestEveryScreenFitsInEveryLanguage lays the screens out in the languages
// other than English, whose words are longer: Polish needs a third more room
// in places. At the smallest window and at the usual one, because that is
// where a word does not fit.
func TestEveryScreenFitsInEveryLanguage(t *testing.T) {
	newApp(t)
	t.Cleanup(func() { _ = words.Speak(words.English) })
	for _, language := range words.Languages() {
		if language == words.English {
			continue
		}
		if err := words.Speak(language); err != nil {
			t.Fatal(err)
		}
		for _, s := range everyScreen(t) {
			for _, size := range sizes[:2] {
				if need := widthNeeded(s.build(), size); need > size.Width {
					t.Errorf("%s in %s at %v asks for %.1f of width", s.name, language.Name(), size, need)
				}
				if need := heightNeeded(s.build(), size); need > size.Height {
					t.Errorf("%s in %s at %v asks for %.1f of height", s.name, language.Name(), size, need)
				}
			}
		}
	}
}

// TestSettingsShowsWhatIsKept - each control stands at its setting when the
// screen opens, and a control for each option the form on Diagnose has.
func TestSettingsShowsWhatIsKept(t *testing.T) {
	newApp(t)
	kept := settings.Default()
	kept.Language, kept.Text, kept.KeepSize, kept.KeepAddresses = words.Polish, 130, false, true
	kept.Folder, kept.LastFolder = `C:\Reports`, `C:\Reports\last`
	kept.Typed = map[string]string{"timeout": "90"}
	kept.Ticked = map[string]bool{"redact": true}
	_, v := Settings(icon(t), "0.1.0", SettingsNow{Settings: kept, System: words.English, At: longFile})

	if Languages()[v.Language.Chosen()] != words.Polish || settings.TextSizes[v.Text.Chosen()] != 130 {
		t.Errorf("the screen opens on language %d and size %d", v.Language.Chosen(), v.Text.Chosen())
	}
	if v.KeepSize.Checked || !v.KeepAddresses.Checked || v.Folder.Text != kept.Folder || v.Forget.Disabled() {
		t.Error("the screen does not show the window's memory as it is kept")
	}
	if v.Typed["timeout"].Text != "90" || !v.Ticked["redact"].Checked {
		t.Error("the screen does not show the options as they are kept")
	}
	for _, o := range request.Offered {
		if v.OptionNotes[o.Switch] == nil || (v.Typed[o.Switch] == nil) == (v.Ticked[o.Switch] == nil) {
			t.Errorf("--%s is in the form on Diagnose and not on Settings", o.Switch)
		}
	}
	if _, fresh := Settings(icon(t), "0.1.0", SettingsNow{Settings: settings.Default(), System: words.English, At: longFile}); !fresh.Forget.Disabled() {
		t.Error("Forget can be pressed with nothing to forget")
	}
}

// TestARefusalUnderAFieldMovesTheOnesBelowIt - a sentence of two lines where
// the hint was one pushes the next field down, rather than being drawn over
// it.
func TestARefusalUnderAFieldMovesTheOnesBelowIt(t *testing.T) {
	newApp(t)
	o, v := Settings(icon(t), "0.1.0", SettingsNow{Settings: settings.Default(), System: words.English, At: longFile})
	w := test.NewTempWindow(t, o)
	w.Resize(fyne.NewSize(look.WindowMinWidth, look.WindowMinHeight))
	top := func(control fyne.CanvasObject) float32 {
		return fyne.CurrentApp().Driver().AbsolutePositionForObject(control).Y
	}
	first := request.Offered[0].Switch
	at := slices.IndexFunc(request.Offered[1:], func(o request.Option) bool { return v.Typed[o.Switch] != nil }) + 1
	next := v.Typed[request.Offered[at].Switch]
	note, was := v.OptionNotes[first], top(next)
	ShowRefusal(note, settings.MayHoldPassword)
	if !note.Refused() {
		t.Fatal("the note does not refuse")
	}
	// The window's own driver lays a screen out again when a part of it asks
	// for more room. The test driver does so when the window changes size.
	w.Resize(fyne.NewSize(look.WindowWidth, look.WindowMinHeight))
	w.Resize(fyne.NewSize(look.WindowMinWidth, look.WindowMinHeight))
	if top(next) <= was {
		t.Errorf("the next field stands at %.1f, where it stood under a hint of one line", top(next))
	}
	if end := top(note) + note.MinSize().Height; end > top(next) {
		t.Errorf("the refusal ends at %.1f, and the next field starts at %.1f", end, top(next))
	}
	ShowRefusal(note, settings.Kept)
	if note.Refused() {
		t.Error("a value that is kept is still refused")
	}
}

// TestNewTroubleIsBroughtIntoView - the message about the settings file stands
// at the top of a screen that may be scrolled to its end, where the change
// that failed was made.
func TestNewTroubleIsBroughtIntoView(t *testing.T) {
	newApp(t)
	o, v := Settings(icon(t), "0.1.0", SettingsNow{Settings: settings.Default(), System: words.English, At: longFile})
	w := test.NewTempWindow(t, o)
	w.Resize(fyne.NewSize(look.WindowMinWidth, look.WindowMinHeight))
	v.Page.ScrollToBottom()
	was := v.Page.Offset.Y
	if was == 0 {
		t.Fatal("the screen does not scroll, so this proves nothing")
	}
	v.ShowWrong(words.T(words.SettingsNotSaved), "The disk is full.")
	if v.Page.Offset.Y >= was {
		t.Errorf("the message is above what is shown: scrolled to %.1f, and it was %.1f", v.Page.Offset.Y, was)
	}
	v.Page.ScrollToBottom()
	down := v.Page.Offset.Y
	v.ShowWrong(words.T(words.SettingsNotSaved), "The disk is still full.")
	if v.Page.Offset.Y != down {
		t.Error("the same trouble said again moved the screen again")
	}
	v.ShowWrong("", "")
	if v.wrong.Visible() {
		t.Error("nothing is wrong, and the message stands")
	}
}
