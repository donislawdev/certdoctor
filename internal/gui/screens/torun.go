package screens

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// toRunList is one list of the card with its heading and where its lines are
// run.
type toRunList struct {
	head, how words.Key
	list      document.ToRunList
}

// ToRun is what the card of commands to run holds: that parts are left to
// fill in, when any are, then the commands a person runs as themself and
// those that need administrator rights - each list with one Copy for all of
// its lines and the notes on them under it - and what to do afterwards. A
// list with no lines is left out.
//
// THE LINES ARE SHOWN, NOT ONLY COPIED. A Copy that put lines nobody had seen
// on the clipboard, for a terminal with administrator rights, would be asking
// for trust the window has no business asking for - every command here is
// for a person to read before running (docs/26 section 7.3).
func ToRun(run document.ToRun) fyne.CanvasObject {
	var rows []fyne.CanvasObject
	if len(run.Placeholders) > 0 {
		rows = append(rows, parts.Message(theme.InfoIcon(), "", words.T(words.ToRunFillIn)))
	}
	for _, l := range []toRunList{
		{words.ToRunYours, words.ToRunYoursHow, run.Yours},
		{words.ToRunAdmin, words.ToRunAdminHow, run.Admin},
	} {
		if len(l.list.Lines) > 0 {
			rows = append(rows, toRunGroup(l))
		}
	}
	rows = append(rows, parts.Para(parts.CaptionMuted, words.T(words.ToRunAfterward)))
	return parts.Stack(look.GapField, rows...)
}

// toRunGroup is one list: its heading and where it is run, the lines with
// their Copy, and the notes the stores give on them.
func toRunGroup(l toRunList) fyne.CanvasObject {
	group := []fyne.CanvasObject{
		parts.Stack(look.GapTight, parts.Text(parts.Strong, words.T(l.head)), parts.Para(parts.CaptionMuted, words.T(l.how))),
		parts.CommandLines(l.list.Lines, false),
	}
	for _, note := range l.list.Notes {
		group = append(group, parts.Para(parts.CaptionMuted, note))
	}
	return parts.Stack(look.GapInline, group...)
}

// storeCards are the cards of a layer with a trust matrix: the matrix, with
// above at its top when there is something to say there, and after it the
// commands its stores give, when they give any.
func storeCards(l document.Layer, open int, above fyne.CanvasObject) []fyne.CanvasObject {
	matrix := []fyne.CanvasObject{parts.Matrix(l.Stores, open)}
	if above != nil {
		matrix = append([]fyne.CanvasObject{above, parts.Rule()}, matrix...)
	}
	cards := []fyne.CanvasObject{parts.Card(words.T(words.MatrixCard), countOf(len(l.Stores)), matrix...)}
	if run := l.ToRun(); run.Count() > 0 {
		cards = append(cards, parts.Card(words.T(words.ToRunCard), countOf(run.Count()), ToRun(run)))
	}
	return cards
}
