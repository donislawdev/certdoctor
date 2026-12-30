package screens

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// AssistantsView is the card of the Settings screen about AI assistants
// (ADR195): what they may do, and what to paste into an app so that it can
// start Cert Doctor. The rest of that screen is about this window. What is
// chosen here counts for the whole account, and "certdoctor mcp allow" in a
// terminal changes the same.
type AssistantsView struct {
	Read, Diagnose, Mask *widget.Check
	Hosts, Folder        *widget.Entry
	Choose               *parts.Button
	// App opens the list of apps, and Copy copies the setup of the one on it.
	App  *parts.Button
	Copy *parts.Copier
	// The notes under the controls. AllowNote also says what is wrong with the
	// file all of it is kept in.
	AllowNote, HostsNote, FolderNote, AppNote *parts.FieldNote
}

// assistantsCard is the card of what p allows.
func assistantsCard(p assistants.Permission) (fyne.CanvasObject, *AssistantsView) {
	v := &AssistantsView{
		Read:     widget.NewCheck(words.T(words.AssistantsRead), nil),
		Diagnose: widget.NewCheck(words.T(words.AssistantsDiagnose), nil),
		Mask:     widget.NewCheck(words.T(words.AssistantsNamesMask), nil),
		Hosts:    widget.NewEntry(), Folder: widget.NewEntry(),
		Choose:     newChoose(),
		Copy:       parts.NewCopier(words.T(words.AssistantsCopy)),
		AllowNote:  parts.NewFieldNote(words.T(words.AssistantsAllowHint)),
		HostsNote:  parts.NewFieldNote(words.T(words.AssistantsHostsHint)),
		FolderNote: parts.NewFieldNote(words.T(words.AssistantsFolderHint)),
		AppNote:    parts.NewFieldNote(""),
	}
	v.Hosts.SetPlaceHolder(words.T(words.AssistantsHostsAny))
	var names []string
	for _, item := range AssistantApps() {
		names = append(names, item.Name)
	}
	v.App = parts.NewButton(parts.Secondary, names[0], theme.MenuDropDownIcon(), nil).Fit(names...)
	v.ShowApp(0)
	v.ShowAllowed(p)
	v.ShowTyped(p)
	return parts.Card(words.T(words.AssistantsCard), nil,
		parts.Para(parts.CaptionMuted, words.T(words.AssistantsNote)), parts.Form(
			parts.FieldWith(words.T(words.AssistantsAllow), parts.Stack(0, tick(v.Read), tick(v.Diagnose)), v.AllowNote),
			parts.FieldWith(words.T(words.AssistantsHosts), v.Hosts, v.HostsNote),
			parts.Field(words.T(words.AssistantsNames), tick(v.Mask), words.T(words.AssistantsNamesHint)),
			parts.FieldWith(words.T(words.AssistantsFolder), parts.RowGrow(look.GapInline, 0, v.Folder, v.Choose), v.FolderNote),
			parts.FieldWith(words.T(words.AssistantsApp), parts.Own(parts.Row(look.GapInline, v.App, v.Copy)), v.AppNote),
		)), v
}

// ShowAllowed ticks what p allows. The rest of the card waits for what it is
// about to be allowed.
func (v *AssistantsView) ShowAllowed(p assistants.Permission) {
	v.Read.SetChecked(p.Read)
	v.Diagnose.SetChecked(p.Diagnose)
	v.Mask.SetChecked(p.Redact)
	for control, on := range map[fyne.Disableable]bool{v.Hosts: p.Diagnose, v.Mask: p.Read, v.Folder: p.Read, v.Choose: p.Read} {
		if on {
			control.Enable()
		} else {
			control.Disable()
		}
	}
}

// ShowTyped puts the list of hosts and the folder of p into their fields. A text
// that was refused stays where it was typed, with the reason under it, for as
// long as the field can be typed in.
func (v *AssistantsView) ShowTyped(p assistants.Permission) {
	if !p.Diagnose || !v.HostsNote.Refused() {
		v.Hosts.SetText(strings.Join(p.Hosts, ", "))
		v.HostsNote.Clear()
	}
	if !p.Read || !v.FolderNote.Refused() {
		v.Folder.SetText(p.Folder)
		v.FolderNote.Clear()
	}
}

// ShowChoosing is the folder while the system's folder window is asked for it.
func (v *AssistantsView) ShowChoosing(asking bool) {
	showChoosing(v.Folder, v.Choose, v.FolderNote, asking)
}

// AssistantApps are the apps the setup is offered for, as the lines of a menu.
func AssistantApps() []parts.MenuItem {
	var items []parts.MenuItem
	for _, app := range assistants.Apps() {
		name := app.Name
		if app.Way() == assistants.FillIn {
			name = words.T(words.AssistantsAppAnother)
		}
		items = append(items, parts.MenuItem{Name: name})
	}
	return items
}

// ShowApp puts the app at i on the button, and what to do with its setup under
// it.
func (v *AssistantsView) ShowApp(i int) {
	v.App.Label = AssistantApps()[i].Name
	v.App.Refresh()
	v.AppNote.Hint(howTo(assistants.Apps()[i]))
}

// howTo is what a person does with the setup of app, once it is copied.
func howTo(app assistants.App) string {
	switch app.Way() {
	case assistants.RunIt:
		return fmt.Sprintf(words.T(words.AssistantsRunIt), app.Name)
	case assistants.EditInApp:
		return fmt.Sprintf(words.T(words.AssistantsEditInApp), app.Name, assistants.ServerName)
	case assistants.AddToEnd:
		return fmt.Sprintf(words.T(words.AssistantsAddToEnd), app.File, app.Name)
	case assistants.FillIn:
		return words.T(words.AssistantsFillIn)
	case assistants.AddToFile:
	}
	return fmt.Sprintf(words.T(words.AssistantsAddToFile), app.File, assistants.ServerName, app.Name)
}
