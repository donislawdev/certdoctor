package render

import "github.com/donislawdev/certdoctor/internal/core/report"

// documentOnly are the keys of the machine readable document that no page for
// people prints - ADR160, decided by the owner 2026-12-02.
//
// A NOTE ABOUT ONE OF THEM IS A NOTE ABOUT THAT DOCUMENT, so it is written there
// and nowhere else. Measured the same day: the terminal page closed with a note
// that "this schema is still moving" and one that the container field "is left
// empty rather than answered no" - two notes about fields a reader of that page
// never sees, beside the one that says what the page itself does not cover.
//
// A KEY GOES HERE ONLY WHILE NO PAGE FOR PEOPLE PRINTS IT. The heading prints the
// platform's system and architecture and not whether it is a container, and no
// page prints the schema version.
var documentOnly = map[string]bool{
	"schema_version":         true,
	"run.platform.container": true,
}

// notesForPeople are the notes a page for people prints: every one except those
// about a key only the machine readable document carries, in their order.
//
// A PAGE THAT WOULD BE LEFT WITH NONE KEEPS THEM ALL. An empty notes section
// says that nothing was skipped and nothing left undetermined, and a page that
// had dropped the only notes there were would be saying that untruly -
// inviolable rule 1. So the pages can go on asking whether the report has any
// notes, and get the same answer about what they print.
func notesForPeople(notes []report.Note) []report.Note {
	shown := make([]report.Note, 0, len(notes))
	for _, note := range notes {
		if !documentOnly[note.Field] {
			shown = append(shown, note)
		}
	}
	if len(shown) == 0 {
		return notes
	}
	return shown
}
