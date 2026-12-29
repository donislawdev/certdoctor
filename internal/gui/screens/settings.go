package screens

import (
	"fmt"
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// SettingsNow is what the Settings screen shows: the settings, and what the
// window knows about them that is no setting.
type SettingsNow struct {
	settings.Settings
	// System is the language the window speaks when it follows the system.
	System words.Language
	// TheirScale says the person set the size of the window outside it, so it
	// is not chosen here.
	TheirScale bool
	// At is the file the settings are kept in.
	At string
	// Allowed is what AI assistants may do, which is no setting of the window.
	Allowed assistants.Permission
	// Wrong and Why are what is wrong with that file, as a title and a
	// sentence - empty when nothing is.
	Wrong, Why string
}

// SettingsView is the Settings screen as whoever runs the window wires it: one
// control for each setting, and the note under each that can refuse what was
// typed.
type SettingsView struct {
	Links []Link
	Tabs  *parts.Tabs
	// Language chooses among Languages.
	Language *parts.Tabs
	// Text chooses among settings.TextSizes, or is nil where the person set
	// the size outside the window.
	Text          *parts.Tabs
	KeepSize      *widget.Check
	Folder        *widget.Entry
	Choose        *parts.Button
	KeepAddresses *widget.Check
	Forget        *parts.Button
	// The options a new diagnosis starts with, and the note under each.
	optionControls
	OptionNotes map[string]*parts.FieldNote
	// FolderNote and Forgot are the notes under the folder and under Forget.
	FolderNote, Forgot *parts.FieldNote

	// Assistants is the card about AI assistants.
	Assistants *AssistantsView

	// wrong is where the screen says what is wrong with the file.
	wrong *fyne.Container
	// Page is the scroll the sections stand in, so a screen drawn again can
	// stand where the one before it stood.
	Page *parts.Scroll
}

// Languages are the languages the Settings screen offers, in its order: the
// system's, said as no language, and each the window speaks.
func Languages() []words.Language { return append([]words.Language{""}, words.Languages()...) }

// Settings is the screen of the window's settings: a card for each thing they
// are about, and at the top what is wrong with their file, when something is.
//
// NO SAVE BUTTON: a change applies and is kept at once, and the lead says so.
// A window with one asks a person to remember to press it, and loses what they
// chose when they do not.
func Settings(icon fyne.Resource, version string, now SettingsNow) (fyne.CanvasObject, *SettingsView) {
	v := &SettingsView{optionControls: newOptionControls(), OptionNotes: map[string]*parts.FieldNote{},
		wrong: parts.Stack(0)}
	intro := parts.Stack(look.GapRow,
		parts.Text(parts.Title, words.T(words.SettingsTitle)),
		parts.Para(parts.BodyMuted, words.T(words.SettingsLead)),
	)
	v.ShowWrong(now.Wrong, now.Why)
	allowed, view := assistantsCard(now.Allowed)
	v.Assistants = view
	c := columnOf(icon, version, PlaceSettings,
		intro, v.wrong, v.windowCard(now), v.runCard(now), v.savingCard(now), allowed, v.keptCard(now))
	v.Links, v.Tabs, v.Page = c.links, c.tabs, c.scroll
	v.ShowRemembered(now.Remembers())
	return c.page, v
}

// windowCard is the window itself: its language, the size of its text, and its
// own size.
func (v *SettingsView) windowCard(now SettingsNow) fyne.CanvasObject {
	var named []string
	for _, l := range Languages() {
		if l == "" {
			named = append(named, fmt.Sprintf(words.T(words.SettingsLanguageSystem), now.System.Name()))
			continue
		}
		named = append(named, l.Name())
	}
	v.Language = parts.NewChoice(named, slices.Index(Languages(), now.Language))
	v.KeepSize = widget.NewCheck(words.T(words.SettingsKeepSize), nil)
	v.KeepSize.SetChecked(now.KeepSize)
	return parts.Card(words.T(words.SettingsWindowCard), nil, parts.Form(
		parts.Field(words.T(words.SettingsLanguage), v.Language, words.T(words.SettingsLanguageHint)),
		v.textField(now),
		parts.Field(words.T(words.SettingsSize), tick(v.KeepSize), ""),
	))
}

// textField is the size of the text to choose, or why it is not chosen here.
func (v *SettingsView) textField(now SettingsNow) fyne.CanvasObject {
	if now.TheirScale {
		return parts.Field(words.T(words.SettingsText),
			parts.Inset(0, look.GapInline, 0, 0, parts.Para(parts.BodyMuted, words.T(words.SettingsTextTheirs))), "")
	}
	var sizes []string
	for _, percent := range settings.TextSizes {
		sizes = append(sizes, fmt.Sprintf(words.T(words.SettingsPercent), percent))
	}
	v.Text = parts.NewChoice(sizes, slices.Index(settings.TextSizes, now.Text))
	return parts.Field(words.T(words.SettingsText), v.Text, words.T(words.SettingsTextHint))
}

// runCard is what the options of a new diagnosis start with: the same
// controls as on the start screen, each with a note that can say why what was
// typed is not kept.
func (v *SettingsView) runCard(now SettingsNow) fyne.CanvasObject {
	var fields []fyne.CanvasObject
	for _, o := range request.Offered {
		control := v.control(o)
		v.OptionNotes[o.Switch] = parts.NewFieldNote(words.T(o.Hint))
		fields = append(fields, parts.FieldWith(words.T(o.Label), control, v.OptionNotes[o.Switch]))
	}
	v.fill(now.Start())
	return parts.Card(words.T(words.SettingsRunCard), nil,
		parts.Para(parts.CaptionMuted, words.T(words.SettingsRunNote)), parts.Form(fields...))
}

// savingCard is the folder reports are saved in.
func (v *SettingsView) savingCard(now SettingsNow) fyne.CanvasObject {
	v.Folder = widget.NewEntry()
	v.Folder.SetText(now.Folder)
	v.Choose = newChoose()
	v.FolderNote = parts.NewFieldNote(words.T(words.SettingsFolderHint))
	return parts.Card(words.T(words.SettingsSaveCard), nil, parts.Form(
		parts.FieldWith(words.T(words.SettingsFolder), parts.RowGrow(look.GapInline, 0, v.Folder, v.Choose), v.FolderNote)))
}

// keptCard is what the window remembers on its own, where, and Forget.
func (v *SettingsView) keptCard(now SettingsNow) fyne.CanvasObject {
	v.KeepAddresses = widget.NewCheck(fmt.Sprintf(words.T(words.SettingsAddressesKeep), settings.MaxAddresses), nil)
	v.KeepAddresses.SetChecked(now.KeepAddresses)
	v.Forget = parts.NewButton(parts.Secondary, words.T(words.SettingsForget), theme.DeleteIcon(), nil)
	v.Forgot = parts.NewFieldNote(words.T(words.SettingsForgetHint))
	return parts.Card(words.T(words.SettingsKeptCard), nil, parts.Form(
		parts.Field(words.T(words.SettingsAddresses), tick(v.KeepAddresses), words.T(words.SettingsAddressesHint)),
		parts.Field(words.T(words.SettingsKeptIn),
			parts.Inset(0, look.GapInline, 0, 0, parts.Path(parts.Body, now.At)), words.T(words.SettingsKeptInHint)),
		parts.FieldWith("", parts.Own(v.Forget), v.Forgot)))
}

// tick is a box to tick with its words beside it, on the line of a form.
func tick(c *widget.Check) fyne.CanvasObject {
	return parts.Height(look.ControlHeight, parts.Own(c))
}

// ShowWrong says at the top of the screen what is wrong with the file the
// settings are kept in, or takes that away when nothing is. What was not said
// before is brought into view: it is about the change just made, which may be
// at the bottom of the screen.
func (v *SettingsView) ShowWrong(title, sentence string) {
	if title == "" {
		v.wrong.Objects = nil
		v.wrong.Hide()
		return
	}
	news := len(v.wrong.Objects) == 0
	v.wrong.Objects = []fyne.CanvasObject{parts.Card("", nil, parts.Message(theme.WarningIcon(), title, sentence))}
	v.wrong.Show()
	v.wrong.Refresh()
	if news && v.Page != nil {
		parts.Reveal(v.Page, v.wrong)
	}
}

// ShowChoosing is the folder while the system's folder window is asked for it:
// where that window is, the field put away until it answers, and the button
// that asked saying Cancel, which stops waiting. Not asking, it is the field
// and its hint again.
func (v *SettingsView) ShowChoosing(asking bool) {
	showChoosing(v.Folder, v.Choose, v.FolderNote, asking)
}

// newChoose is the button that asks the system for a folder, as wide as either
// word it says.
func newChoose() *parts.Button {
	return parts.NewButton(parts.Secondary, words.T(words.SaveChoose), theme.FolderOpenIcon(), nil).
		Fit(words.T(words.SaveChoose), words.T(words.Cancel))
}

// showChoosing is ShowChoosing for a folder on any card of the screen.
func showChoosing(folder *widget.Entry, choose *parts.Button, note *parts.FieldNote, asking bool) {
	label, icon := words.SaveChoose, theme.FolderOpenIcon()
	if asking {
		label, icon = words.Cancel, theme.CancelIcon()
		folder.Disable()
		note.Tell(words.T(words.SaveChoosingWhat))
	} else {
		folder.Enable()
		note.Clear()
	}
	choose.Label, choose.Icon = words.T(label), icon
	choose.Refresh()
}

// ShowRemembered lets Forget be pressed while there is something to forget.
func (v *SettingsView) ShowRemembered(something bool) {
	if something {
		v.Forget.Enable()
		return
	}
	v.Forget.Disable()
}

// ShowRefusal says under a field why what was typed is not kept, or shows its
// hint again when it is.
func ShowRefusal(note *parts.FieldNote, r settings.Refusal) {
	if sentence := r.Sentence(); sentence != "" {
		note.Refuse(sentence)
		return
	}
	note.Clear()
}
