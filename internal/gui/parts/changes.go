package parts

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// The parts of the comparison with the run before: what stands under the
// verdict, and the rows of the page that lists every change.

// Since is what changed since the run before, for the place under the
// sentence of a verdict: the sign of a look back, the sentence, and under it
// what a person should know before they trust it, or nothing.
func Since(sentence, hint string) fyne.CanvasObject {
	text := []fyne.CanvasObject{Para(Body, sentence)}
	if hint != "" {
		text = append(text, Para(CaptionMuted, hint))
	}
	return RowTop(look.GapInline, 1, mutedSign(theme.HistoryIcon(), look.IconControl), Stack(look.GapTight, text...))
}

// Side is one side of a change: how it looks and the word that says it.
type Side struct {
	Tone look.Tone
	Word string
}

// StatusSide is a status of the report as a side of a change.
func StatusSide(s document.Status) Side { return Side{ToneOf(s), string(s)} }

// TrustSide is a store's answer as a side of a change, or that the run did
// not find the store.
func TrustSide(t document.Trust, absent bool) Side {
	if absent {
		return Side{look.ToneNeutral, words.T(words.ChangesAbsent)}
	}
	tone, word := TrustTone(t)
	return Side{tone, words.T(word)}
}

// WaySide is which way a program goes, as a pill and as a side of a change, or
// that the run did not find the program. Only a program that goes past a proxy
// is a warning: going straight where no proxy is named is what it should do.
func WaySide(w document.Way, absent bool) Side {
	if absent {
		return Side{look.ToneNeutral, words.T(words.ChangesAbsent)}
	}
	switch w {
	case document.WayPast:
		return Side{look.ToneWarn, words.T(words.ProgramPast)}
	case document.WayProxy:
		return Side{look.ToneNeutral, words.T(words.ProgramViaProxy)}
	case document.WayDirect:
		return Side{look.ToneNeutral, words.T(words.ProgramDirect)}
	case document.WayUnknown:
		// below
	}
	return Side{look.ToneUnknown, words.T(words.ProgramUnknown)}
}

// ChangeHead names the columns of the rows under it: then, now, and what
// changed.
func ChangeHead() fyne.CanvasObject {
	return changeLine(
		Text(CaptionStrong, words.T(words.ChangesThen)), Gap(look.IconControl),
		Text(CaptionStrong, words.T(words.ChangesNow)), Gap(0))
}

// ChangeRow is one thing that changed: what it was, what it is, and what it
// is about.
func ChangeRow(was, is Side, about fyne.CanvasObject) fyne.CanvasObject {
	side := func(s Side) fyne.CanvasObject { return Own(Pill(s.Tone, s.Word, look.Surface)) }
	arrow := Height(look.BadgeHeight, Middle(mutedSign(theme.NavigateNextIcon(), look.IconControl)))
	return changeLine(side(was), arrow, side(is), about)
}

// changeLine lays the head and every row alike, so a column is as wide all
// the way down the page.
func changeLine(was, arrow, is, about fyne.CanvasObject) fyne.CanvasObject {
	return RowTop(look.GapInline, 3, Width(look.ColTrusts, was), arrow, Width(look.ColTrusts, is), about)
}
