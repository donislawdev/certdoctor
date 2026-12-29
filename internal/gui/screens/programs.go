package screens

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/model"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// programCards is the card of the programs on this machine and which way each
// goes to the address, or nothing without a program - ADR191.
//
// IT IS THE FIRST CARD OF ITS LAYER. Which program goes past the proxy is what a
// person opens the page for, and the places the settings are in, under it, are
// where that answer comes from.
func programCards(programs []model.Program) []fyne.CanvasObject {
	if len(programs) == 0 {
		return nil
	}
	return []fyne.CanvasObject{parts.Card(words.T(words.ProgramsCard), countOf(len(programs)), Programs(model.Groups(programs)))}
}

// Programs is what that card holds: the programs that go the same way together,
// each group with its way, what decides it and the command where there is one.
func Programs(groups []model.ProgramGroup) fyne.CanvasObject {
	rows := []fyne.CanvasObject{parts.Para(parts.BodyMuted, words.T(words.ProgramsLead))}
	for _, g := range groups {
		way, names := parts.WaySide(g.Way, false), strings.Join(g.Names, ", ")
		group := []fyne.CanvasObject{
			parts.RowTop(look.GapInline, 0, parts.Para(parts.Strong, names),
				parts.Pill(way.Tone, way.Word, look.Surface)),
			parts.Fields(programRows(names, g.Program)),
		}
		if g.Command != "" {
			group = append(group, parts.Command(g.Command, g.NeedsAdmin, g.Elevation, g.Caveat, nil))
		}
		rows = append(rows, parts.Rule(), parts.Stack(look.GapInline, group...))
	}
	return parts.Stack(look.GapRow, rows...)
}

// programRows are the rows under one group: the proxy, what decides, and the
// report's reasons and notes. names are the programs of the group.
func programRows(names string, p model.Program) []parts.FieldRow {
	var rows rowList
	rows.add(words.EvProxy, p.Proxy)
	note := ""
	switch {
	case p.Way == model.WayPast && p.DecidedBy == model.ByNothing:
		// The place that names the proxy says it all, and no setting decided.
	case p.Way == model.WayPast:
		note = fmt.Sprintf(words.T(words.ProgramSwitchedOff), names)
	case p.Way == model.WayDirect && p.DecidedBy != model.ByNothing:
		note = words.T(words.ProgramLeftOut)
	}
	if p.Way != model.WayPast || p.DecidedBy != model.ByNothing {
		rows.addNoted(words.ProgramDecidedBy, placeSaid(p.DecidedBy, p.Setting, p.File), note)
	}
	if p.Way == model.WayPast {
		rows.addNoted(words.ProgramNamedIn, placeSaid(p.NamedBy, p.Variable, ""),
			fmt.Sprintf(words.T(words.ProgramNotRead), names))
	}
	rows.add(words.ProgramWhy, p.Why)
	for _, note := range p.Notes {
		rows.add(words.EvNote, note)
	}
	return rows
}

// placeSaid names a place that decides: the setting and the file it is in, or
// the place itself where the setting has no name a person could look for.
func placeSaid(by, setting, file string) string {
	switch {
	case setting != "" && file != "":
		return fmt.Sprintf(words.T(words.ProgramSettingIn), setting, file)
	case setting != "":
		return setting
	}
	switch by {
	case model.BySystemSettings:
		return words.T(words.ProgramBySystem)
	case model.ByScript:
		return words.T(words.ProgramByScript)
	case model.ByNothing:
		return words.T(words.ProgramByNothing)
	}
	return ""
}
