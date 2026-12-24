package catalogue

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// SettingsParts is the page of what the Settings screen (D32) is made of
// beside the boxes and switches every screen has: one of a few to choose from,
// the line under a field in each thing it says, and the address field with its
// list of addresses kept.
func SettingsParts() fyne.CanvasObject {
	return page(words.CatSettings, parts.Stack(look.GapCard,
		parts.Card(words.T(words.CatChoice), nil, choices()),
		parts.Card(words.T(words.CatNotes), nil, notes()),
		parts.Card(words.T(words.CatRecent), nil, recent())))
}

// choices is one of a few to choose from: with each of its names chosen, in
// every state the pointer and the keyboard put a name in, and with names as
// long as they come.
func choices() fyne.CanvasObject {
	sizes := []string{"100%", "110%", "120%"}
	states := []struct {
		chosen, at int
		state      parts.State
		name       words.Key
	}{
		{0, 0, parts.Rest, words.CatRest},
		{2, 0, parts.Hover, words.CatHover},
		{1, 0, parts.Focused, words.CatFocus},
		{1, 1, parts.Focused, words.CatSelFocus},
	}
	var cells []fyne.CanvasObject
	for _, s := range states {
		cells = append(cells, labelled(s.name, parts.NewChoice(sizes, s.chosen).Pin(s.at, s.state)))
	}
	long := parts.NewChoice([]string{fmt.Sprintf(words.T(words.SettingsLanguageSystem), words.English.Name()),
		words.T(words.CatSampleLong)}, 0)
	return parts.Stack(look.GapCard, parts.Row(look.GapCard, cells...), labelled(words.CatLongLabel, long))
}

// notes is the line under a field: its hint, what is going on, what came of
// pressing the button beside it, and why what was typed is not kept.
func notes() fyne.CanvasObject {
	field := func(name words.Key, show func(*parts.FieldNote)) fyne.CanvasObject {
		folder := widget.NewEntry()
		folder.SetText(`C:\Users\jdoe\Documents\Reports for the ticket`)
		note := parts.NewFieldNote(words.T(words.SettingsFolderHint))
		show(note)
		return parts.FieldWith(words.T(name), folder, note)
	}
	return parts.Form(
		field(words.CatRest, func(*parts.FieldNote) {
			// Nothing has happened to the field, so its note keeps the hint.
		}),
		field(words.CatWaiting, func(n *parts.FieldNote) { n.Tell(words.T(words.SaveChoosingWhat)) }),
		field(words.CatDone, func(n *parts.FieldNote) { n.Say(words.T(words.SettingsForgotten)) }),
		field(words.CatRefused, func(n *parts.FieldNote) { n.Refuse(words.T(words.SettingsPassword)) }),
	)
}

// recent is the address field with the button that opens the addresses kept,
// and the menu it opens: a name alone on each line, cut where it is longer
// than the menu.
func recent() fyne.CanvasObject {
	address := widget.NewEntry()
	address.ActionItem = parts.NewButton(parts.Quiet, words.T(words.TargetRecent), theme.MenuDropDownIcon(), nil)
	address.SetText("https://example.com")
	menu, rows := parts.Menu([]parts.MenuItem{
		{Name: "https://example.com"},
		{Name: "https://example.com:8443"},
		{Name: "https://a-rather-long-name-of-a-host-nobody-types-twice.department.corp.example:8443"},
	}, nil, nil)
	rows[1].Pin(parts.Hover)
	return parts.RowTop(look.GapCard, -1,
		parts.Width(look.SheetColumn, labelled(words.CatFilled, address)),
		labelled(words.CatOpen, menu))
}
