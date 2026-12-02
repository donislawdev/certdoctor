package render

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// schemaNote is the note every run carries about its own schema, spelled as the
// command line writes it.
var schemaNote = report.Note{
	Kind:  report.NoteUndetermined,
	Field: "schema_version",
	Detail: "this schema is still moving and will keep moving until certdoctor reaches 1.0.0 - " +
		"pin this version only if you are prepared to update, and read CHANGELOG.md before you do",
}

// layersNote is a note about what the page itself shows.
var layersNote = report.Note{
	Kind:   report.NoteNotImplemented,
	Field:  "layers",
	Detail: "diagnosis from inside a container is not built yet",
}

// TestANoteAboutAKeyOnlyTheDocumentCarriesStaysInTheDocument holds ADR160's
// third decision: the note about schema_version is for whoever reads the
// machine readable document, and it is there and on no page for people - while
// a note about what a page shows reaches every one of them.
//
// THE KEY IS NAMED HERE, not read from the renderer's list, so a list that grew
// to take every note would fail rather than pass.
func TestANoteAboutAKeyOnlyTheDocumentCarriesStaysInTheDocument(t *testing.T) {
	r := everyStatusReport()
	r.Notes = []report.Note{layersNote, schemaNote}

	document, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	if !containsEscaped(string(document), schemaNote.Detail) {
		t.Error("the note about the schema left the machine readable document")
	}
	for name, page := range peoplePages(t, r) {
		if strings.Contains(page, "this schema is still moving") {
			t.Errorf("%s: the note about schema_version reached a page that prints no schema", name)
		}
		if !containsEscaped(page, layersNote.Detail) {
			t.Errorf("%s: the note about the layers did not reach the page", name)
		}
	}
}

// TestAPageLeftWithNoNotesKeepsThemAll is inviolable rule 1 at the edge of that
// decision: a page that dropped the only notes there were would print "nothing
// was skipped and nothing was left undetermined", which is untrue of a run with
// a note.
func TestAPageLeftWithNoNotesKeepsThemAll(t *testing.T) {
	r := everyStatusReport()
	r.Notes = []report.Note{schemaNote}
	for name, page := range peoplePages(t, r) {
		if strings.Contains(page, "nothing was skipped") {
			t.Errorf("%s: the page says nothing was skipped about a run that left something undetermined", name)
		}
		if !strings.Contains(page, "this schema is still moving") {
			t.Errorf("%s: the only note of the run did not reach the page", name)
		}
	}
}
