package screens

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// What the report screen says about the run before it (document.Changes): a
// sentence or two under the verdict, always in sight, and a page of its own
// that lists every change.

// Since is what stands under the verdict about the run before, or nil when
// there is nothing to compare with.
//
// NOTHING CHANGED IS SAID AS WELL. A person runs the diagnosis again after
// they ran a command, and that sentence is how they learn it did not help.
func Since(c *document.Changes) fyne.CanvasObject {
	if c == nil {
		return nil
	}
	hint := ""
	switch c.Variable {
	case document.ForAccount:
		hint = words.T(words.ChangesAccount)
	case document.ForShell:
		hint = words.T(words.ChangesShell)
	case document.NoVariable:
		// no command of the report sets one
	}
	return parts.Since(sinceSentence(*c), hint)
}

// sinceSentence is the sentences under the verdict. What the person asked for
// is said - the result, the stores that started or stopped trusting the server
// and the programs that go through the proxy now - and when anything else changed too, how many changes the page
// lists, so the sentence is never read as all there was.
func sinceSentence(c document.Changes) string {
	said := []string{fmt.Sprintf(words.T(words.ChangesSince), clockOf(c))}
	count := c.Count()
	if count == 0 {
		return strings.Join(append(said, words.T(words.ChangesNone)), " ")
	}
	named := 0
	switch {
	case c.ResultChanged():
		named++
		said = append(said, fmt.Sprintf(words.T(words.ChangesResult), c.Was.Status, c.Is.Status))
	case c.Reason:
		named++
		said = append(said, fmt.Sprintf(words.T(words.ChangesReason), c.Is.Status))
	default:
		said = append(said, fmt.Sprintf(words.T(words.ChangesStill), c.Is.Status))
	}
	for _, s := range []struct {
		key words.Key
		n   int
	}{{words.ChangesGained, c.Gained()}, {words.ChangesLost, c.Lost()}, {words.ChangesThrough, c.Through()}} {
		if s.n > 0 {
			named += s.n
			said = append(said, fmt.Sprintf(words.T(s.key), s.n))
		}
	}
	if c.Leaf != nil {
		named++
		said = append(said, words.T(words.ChangesSent))
	}
	if named < count {
		said = append(said, fmt.Sprintf(words.T(words.ChangesListed), count))
	}
	return strings.Join(said, " ")
}

// changedLine is the line under the rail's entry of what changed, or nothing
// when there is no page for it to open.
func changedLine(c *document.Changes) string {
	if c == nil || c.Count() == 0 {
		return ""
	}
	return fmt.Sprintf(words.T(words.ChangesRail), c.Count(), clockOf(*c))
}

// clockOf is when the earlier run began: the hour of the day, and the day
// before it when that was another one.
func clockOf(c document.Changes) string {
	const day = time.DateOnly
	if c.Then.Format(day) == c.Now.Format(day) {
		return c.Then.Format("15:04")
	}
	return c.Then.Format(day + " 15:04")
}

// ChangesPage lists every change: the result, the stores, the programs, the
// layers and the certificate the server sent, a card each, and no card for what did not
// change.
func ChangesPage(c document.Changes) fyne.CanvasObject {
	cards := []fyne.CanvasObject{parts.Stack(look.GapTight,
		parts.Height(look.ControlHeight, parts.Middle(parts.Text(parts.Heading, words.T(words.ChangesTitle)))),
		parts.Para(parts.BodyMuted, fmt.Sprintf(words.T(words.ChangesPage), clockOf(c))),
	)}
	if c.ResultChanged() || c.Reason {
		cards = append(cards, parts.Card(words.T(words.ChangesResultCard), nil, parts.ChangeHead(), parts.Rule(),
			parts.ChangeRow(parts.StatusSide(c.Was.Status), parts.StatusSide(c.Is.Status), parts.Gap(0)),
			parts.Stack(look.GapTight,
				parts.Text(parts.CaptionStrong, words.T(words.ChangesSaid)),
				parts.Para(parts.Body, c.Was.Sentence),
			)))
	}
	var stores []fyne.CanvasObject
	for _, s := range c.Stores {
		stores = append(stores, parts.ChangeRow(parts.TrustSide(s.Was, s.New), parts.TrustSide(s.Is, s.Gone), parts.Stack(look.GapTight,
			parts.Text(parts.Strong, s.Runtime),
			parts.Path(parts.MonoMuted, s.Instance),
		)))
	}
	var layers []fyne.CanvasObject
	for _, l := range c.Layers {
		layers = append(layers, parts.ChangeRow(parts.StatusSide(l.Was), parts.StatusSide(l.Is.Status), parts.Stack(look.GapTight,
			parts.Row(look.GapInline, parts.Text(parts.CaptionMuted, l.Is.ID), parts.Text(parts.Strong, l.Is.Name)),
			parts.Para(parts.BodyMuted, l.Is.Detail),
		)))
	}
	cards = append(cards, changeCard(words.ChangesStoresCard, stores)...)
	cards = append(cards, changeCard(words.ProgramsCard, programChanges(c.Programs))...)
	cards = append(cards, changeCard(words.ChangesLayersCard, layers)...)
	if c.Leaf != nil {
		cards = append(cards, parts.Card(words.T(words.ChangesLeafCard), nil,
			parts.Text(parts.CaptionStrong, words.T(words.ChangesThen)), parts.Fields(leafRows(c.Leaf.Was)),
			parts.Rule(),
			parts.Text(parts.CaptionStrong, words.T(words.ChangesNow)), parts.Fields(leafRows(c.Leaf.Is))))
	}
	return parts.Stack(look.GapCard, cards...)
}

// programChanges are the rows of the programs that go another way, each with the
// proxy it goes through now.
func programChanges(programs []document.ProgramChange) []fyne.CanvasObject {
	var rows []fyne.CanvasObject
	for _, p := range programs {
		about := []fyne.CanvasObject{parts.Text(parts.Strong, p.Name)}
		if p.Is.Proxy != "" {
			about = append(about, parts.Path(parts.MonoMuted, p.Is.Proxy))
		}
		rows = append(rows, parts.ChangeRow(parts.WaySide(p.Was.Way, p.New), parts.WaySide(p.Is.Way, p.Gone),
			parts.Stack(look.GapTight, about...)))
	}
	return rows
}

// changeCard is the card of one kind of change, or nothing without rows.
func changeCard(title words.Key, rows []fyne.CanvasObject) []fyne.CanvasObject {
	if len(rows) == 0 {
		return nil
	}
	body := []fyne.CanvasObject{parts.ChangeHead()}
	for _, row := range rows {
		body = append(body, parts.Rule(), row)
	}
	return []fyne.CanvasObject{parts.Card(words.T(title), countOf(len(rows)), body...)}
}

// leafRows are what tells one certificate of a server from the next one: who
// it is for, who signed it, until when, and its fingerprint. The rest of it is
// on the page of the layer that got it.
func leafRows(c document.Certificate) []parts.FieldRow {
	var rows rowList
	rows.add(words.CertSubject, c.Subject)
	rows.add(words.CertNames, strings.Join(c.Names, ", "))
	rows.add(words.CertIssuer, c.Issuer)
	rows.add(words.CertUntil, when(c.NotAfter))
	rows.add(words.CertFingerprint, c.Fingerprint)
	return rows
}
