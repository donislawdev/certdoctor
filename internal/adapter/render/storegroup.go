package render

import (
	"fmt"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// THE ROWS OF ONE RUNTIME THAT SAY THE SAME THING STAND UNDER ONE HEADING on the
// three pages for people - ADR160, decided by the owner 2026-12-02. Measured the
// same day on the development machine: seven Java stores refusing one chain took
// 63 lines of the terminal page, every row repeating its reason, its elevation
// and its note, and differing only in the path, the anchor count and the
// command. The machine readable document is not touched - it keeps one entry
// per store, which is what a program reading it counts on.
//
// THE THREE PAGES SHARE THIS, so a reader moving from the console to a pasted
// report meets the same grouping - inviolable rule 12.

// entry is one item of a layer's findings as a page prints them: a finding on
// its own, or a group of trust store rows.
type entry struct {
	finding report.Finding
	group   *storeGroup
}

// storeGroup is two or more trust store rows, one after another in the matrix,
// that differ only in what each store is, how many anchors it holds, and the
// command that would repair it.
type storeGroup struct {
	runtime string
	// answer and rest are the sentence every member says after its own name and
	// count - report.StoreAnswer and report.StoreRest.
	answer string
	rest   string
	source report.Source
	// fix holds what every member's command shares - its elevation, its
	// placeholders and its caveat - and is nil when no member has a command.
	// Its Command is set only when every member's command is the same line.
	fix     *report.Fix
	members []storeMember
}

// storeMember is what a page prints for one store of a group.
type storeMember struct {
	instance string
	// anchors is the count in the words the store's own sentence used, and is
	// empty for a store that could not be assessed.
	anchors string
	// command is this store's command when the members' commands differ.
	command string
}

// heading is the sentence the group stands under. "Each of" keeps the verb of
// the answer as every row already spelled it.
func (g storeGroup) heading() string {
	return fmt.Sprintf("each of %d %s stores %s%s", len(g.members), g.runtime, g.answer, g.rest)
}

// headingFinding is the heading as a finding, so a page lays it out and
// measures it as it lays out any other row.
func (g storeGroup) headingFinding() report.Finding {
	return report.Finding{Kind: report.FindingTrustStore, Summary: g.heading(), Source: g.source}
}

// headings is what a page measures a layer's columns on: every finding that
// stands on its own, and every group's heading in place of its rows.
func headings(entries []entry) []report.Finding {
	measured := make([]report.Finding, 0, len(entries))
	for _, e := range entries {
		if e.group != nil {
			measured = append(measured, e.group.headingFinding())
			continue
		}
		measured = append(measured, e.finding)
	}
	return measured
}

// groupStores sets the trust store rows of one runtime that say the same thing,
// one after another, under one heading, and keeps every other finding as it is
// and in its order.
//
// ONLY NEIGHBOURS ARE GROUPED. The matrix comes out runtime by runtime, so the
// rows that belong together are already side by side, and gathering rows from
// further down would reorder the page a reader compares against --json.
//
// A ROW THAT CANNOT BE CUT STAYS WHOLE. report.StoreRest says where a row's own
// words begin, and a row it cannot cut - worded some other way, or saying more
// in its brackets than a count - is printed as the sentence it is.
func groupStores(findings []report.Finding) []entry {
	entries := make([]entry, 0, len(findings))
	for i := 0; i < len(findings); {
		key, ok := groupKeyOf(findings[i])
		end := i + 1
		for ok && end < len(findings) {
			next, nextOK := groupKeyOf(findings[end])
			if !nextOK || !key.same(next) {
				break
			}
			end++
		}
		if end-i < 2 {
			entries = append(entries, entry{finding: findings[i]})
			i++
			continue
		}
		entries = append(entries, entry{group: newGroup(key, findings[i:end])})
		i = end
	}
	return entries
}

// groupKey is what two rows have to share to stand under one heading.
type groupKey struct {
	runtime string
	answer  string
	rest    string
	source  report.Source
	// fix is the row's command, compared without the command line itself.
	fix *report.Fix
}

// groupKeyOf is a row's key, and false for a finding that is not a trust store
// row cut where report.StoreRest cuts it.
func groupKeyOf(finding report.Finding) (groupKey, bool) {
	store := finding.TrustStore
	if finding.Kind != report.FindingTrustStore || store == nil {
		return groupKey{}, false
	}
	rest, ok := report.StoreRest(*store, finding.Summary)
	if !ok {
		return groupKey{}, false
	}
	return groupKey{
		runtime: store.Runtime,
		answer:  report.StoreAnswer(store.TrustsPresentedChain),
		rest:    rest,
		source:  finding.Source,
		fix:     store.Fix,
	}, true
}

// same says two rows can share a heading. Their commands may differ, and
// everything said around a command may not: a shared line of elevation or a
// shared note has to be true of every member it stands over.
func (k groupKey) same(other groupKey) bool {
	if k.runtime != other.runtime || k.answer != other.answer || k.rest != other.rest || k.source != other.source {
		return false
	}
	if k.fix == nil || other.fix == nil {
		return k.fix == nil && other.fix == nil
	}
	return k.fix.RequiresElevation == other.fix.RequiresElevation &&
		k.fix.Elevation == other.fix.Elevation &&
		k.fix.Caveat == other.fix.Caveat &&
		slices.Equal(k.fix.Placeholders, other.fix.Placeholders)
}

// newGroup builds the group of rows that share key.
func newGroup(key groupKey, rows []report.Finding) *storeGroup {
	group := &storeGroup{runtime: key.runtime, answer: key.answer, rest: key.rest, source: key.source}
	shared := true
	for _, row := range rows {
		store := row.TrustStore
		member := storeMember{instance: store.Instance}
		if store.TrustsPresentedChain != nil {
			member.anchors = report.StoreAnchors(store.TrustAnchorCount)
		}
		if store.Fix != nil {
			member.command = store.Fix.Command
			shared = shared && member.command == rows[0].TrustStore.Fix.Command
		}
		group.members = append(group.members, member)
	}
	if key.fix == nil {
		return group
	}
	fix := *key.fix
	fix.Command = ""
	if shared {
		// ONE LINE FOR EVERY MEMBER WHEN IT IS THE SAME LINE - measured: the two
		// git binaries of one install read one bundle, so their commands are
		// identical, and printing it twice would read as two things to run.
		fix.Command = key.fix.Command
		for i := range group.members {
			group.members[i].command = ""
		}
	}
	group.fix = &fix
	return group
}
