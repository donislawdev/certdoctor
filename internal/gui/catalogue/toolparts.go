package catalogue

import (
	"strings"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// toolList is a tool in the list in every state, with a name and a summary
// as long as any will be, beside the list itself after a search left nothing.
func toolList() fyne.CanvasObject {
	w, _ := words.Tool("jwt")
	items := []struct {
		title, summary string
		chosen         bool
		state          parts.State
		name           words.Key
	}{
		{w.Title, w.Summary, true, parts.Rest, words.CatSelected},
		{w.Title, w.Summary, false, parts.Rest, words.CatRest},
		{w.Title, w.Summary, false, parts.Hover, words.CatHover},
		{w.Title, w.Summary, false, parts.Focused, words.CatFocus},
		{words.T(words.CatSampleLong), words.T(words.CatSampleLong), false, parts.Rest, words.CatLongLabel},
	}
	var cells []fyne.CanvasObject
	for _, it := range items {
		cells = append(cells, parts.Width(look.RailWidth, labelled(it.name, parts.ToolItem(it.title, it.summary, it.chosen, it.state))))
	}
	empty := parts.NewToolList(words.T(words.ToolsHead), words.T(words.ToolsSearch), words.T(words.ToolsNoMatch),
		[]parts.ToolGroup{{Title: words.Category("tokens"), Tools: []parts.ToolEntry{{ID: "jwt", Title: w.Title, Summary: w.Summary}}}}, "jwt")
	empty.Filter(func(string) bool { return false })
	cells = append(cells, parts.Width(look.RailWidth, labelled(words.CatNothing, empty)))
	return parts.Card(words.T(words.CatToolList), nil, parts.Row(look.GapCard, cells[:3]...), parts.Row(look.GapCard, cells[3:]...))
}

// toolAnswer is a tool's answer in every kind of block: a check of each
// status, one with a sentence as long as they come, a table of fields with
// and without a judgement and with a value longer than its column, a block
// of code with a line longer than the card, and a paragraph.
func toolAnswer() fyne.CanvasObject {
	var checks []fyne.CanvasObject
	for _, s := range []document.Status{document.Fail, document.Warn, document.Unknown, document.Pass} {
		checks = append(checks, parts.Check(s, words.T(words.CatSampleLong)))
	}
	fields := parts.Fields([]parts.FieldRow{
		{Label: "Expires (exp)", Value: "2026-11-12 09:00:00 UTC", Note: "3 hours ago", Status: document.Fail},
		{Label: "Issued (iat)", Value: "2026-11-12 08:00:00 UTC", Note: "4 hours ago"},
		{Label: "Key ID", Value: "projects/qa-env/locations/global/keyRings/signing/cryptoKeys/jwt-signer/cryptoKeyVersions/7"},
		{Label: words.T(words.CatSampleLong), Value: words.T(words.CatSampleLong)},
	})
	code := "{\n  \"alg\": \"RS256\",\n  \"x5t\": \"" + strings.Repeat("0123456789abcdef", 8) + "\"\n}"
	return parts.Stack(look.GapCard,
		parts.Card(words.T(words.CatToolParts), nil, append(checks, fields)...),
		parts.Card(words.T(words.CatToolCode), parts.CopyButton(code, false), parts.CodeBlock(code),
			parts.Para(parts.Body, words.T(words.CatSampleLong))),
	)
}

// toolInput is a tool's input box with the line under it: empty with its
// hint, filled with a token longer than its width, after a paste over what it
// takes (ADR144), and disabled.
func toolInput() fyne.CanvasObject {
	token := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + strings.Repeat("eyJzdWIiOiJxYS11c2VyLTAwNDIifQ", 6) + ".c2lnbmF0dXJl"
	box := func(text string, refused, disabled bool) fyne.CanvasObject {
		e, _, field, _ := screens.ToolInput("jwt", 0)
		e.SetText(text)
		if disabled {
			e.Disable()
		}
		if refused {
			e.OnRefused()
		}
		return field
	}
	return parts.Card(words.T(words.CatToolInput), nil,
		labelled(words.CatEmpty, box("", false, false)),
		labelled(words.CatFilled, box(token, false, false)),
		labelled(words.CatTooLong, box("", true, false)),
		labelled(words.CatDisabled, box(token, false, true)),
	)
}

// ToolParts is the page of every part of the tools (D23) in every state:
// a page of its own beside Parts, because the tools will be dozens and
// one page holding every part of the window and of every tool is a page
// nobody reads to its end.
func ToolParts() fyne.CanvasObject {
	return page(words.CatToolsPage, parts.Stack(look.GapCard, tabs(), toolList(), toolInput(), toolAnswer()))
}
