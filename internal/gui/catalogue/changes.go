package catalogue

import (
	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// verdicts is the card a report opens with, on its own and with what changed
// since the run before under its sentence.
func verdicts(r document.Report) fyne.CanvasObject {
	return parts.Stack(look.GapCard, parts.Card(words.T(words.CatVerdict), nil, parts.Verdict(r, nil, nil)), changes(r))
}

// changes is the comparison with the run before: what stands under a verdict,
// with a hint and without one, its entry in the list of layers in every state,
// and a row for every answer a thing can have had and have - one of them the
// widest there is, beside a path that does not fit its line.
func changes(r document.Report) fyne.CanvasObject {
	const file = `C:\Users\jdoe\AppData\Local\Programs\A program with a long name\releases\27.0.1.0.3\bin\python.exe`
	entry := func(name words.Key, line string, chosen bool, s parts.State) fyne.CanvasObject {
		return parts.Width(look.RailWidth, labelled(name, parts.ChangedEntry(line, chosen).Pin(s)))
	}
	about := func(name, where string) fyne.CanvasObject {
		return parts.Stack(look.GapTight, parts.Text(parts.Strong, name), parts.Path(parts.MonoMuted, where))
	}
	const line = "Changes: 3, since 14:32"
	return parts.Card(words.T(words.CatChanges), nil, parts.Stack(look.GapCard,
		parts.Verdict(r, parts.NewCopier(words.T(words.CopyTicket)).Button, parts.Since("Compared with the run at 14:32. The result is still FAIL.", words.T(words.ChangesAccount))),
		parts.Since(words.T(words.CatSampleLong), ""),
		parts.Row(look.GapCard,
			entry(words.CatRest, line, false, parts.Rest),
			entry(words.CatHover, line, false, parts.Hover),
			entry(words.CatFocus, line, false, parts.Focused)),
		parts.Row(look.GapCard,
			entry(words.CatSelected, line, true, parts.Rest),
			entry(words.CatSelFocus, line, true, parts.Focused),
			entry(words.CatLongLabel, words.T(words.CatSampleLong), false, parts.Rest)),
		parts.Stack(look.GapRow,
			parts.ChangeHead(), parts.Rule(),
			parts.ChangeRow(parts.StatusSide(document.Fail), parts.StatusSide(document.Pass), parts.Text(parts.Strong, r.Layers[5].Name)), parts.Rule(),
			parts.ChangeRow(parts.StatusSide(document.Unknown), parts.StatusSide(document.Warn), parts.Text(parts.Strong, r.Layers[2].Name)), parts.Rule(),
			parts.ChangeRow(parts.TrustSide(document.TrustNo, false), parts.TrustSide(document.TrustYes, false), about("java", file)), parts.Rule(),
			parts.ChangeRow(parts.TrustSide(document.TrustNotAssessed, false), parts.TrustSide(document.TrustUnchecked, false), about("git", file)), parts.Rule(),
			parts.ChangeRow(parts.TrustSide(document.TrustYes, true), parts.TrustSide(document.TrustYes, false), about("python", file))),
	))
}
