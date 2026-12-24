//go:build cgo

package main

import (
	"bytes"
	"testing"

	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TestRunAgainShowsWhatChanged runs the diagnosis, runs it again after a
// store was repaired, and goes to the page of what changed: the first report
// says nothing of a comparison, the second opens on its verdict's layer as
// every report does, and the page chosen stays the page shown when the window
// is drawn again in another language.
func TestRunAgainShowsWhatChanged(t *testing.T) {
	inEnglishAfter(t)
	win, h := reported(t)
	if showsText(win.w.Content(), words.T(words.ChangesTitle)) {
		t.Fatal("the first report of an address says what changed")
	}
	opened := win.report.Chosen()

	win.report.Again.OnTapped()
	repaired := bytes.Replace(exampleReport(t), []byte(`"trusts_presented_chain": false`), []byte(`"trusts_presented_chain": true`), 1)
	h.runs[len(h.runs)-1].done(flow.Process{Out: repaired, Code: 4})
	if !showsText(win.w.Content(), words.T(words.ChangesTitle)) || win.report.Chosen() != opened {
		t.Fatalf("after Run again the window shows what changed: %v, and stands on layer %d, want %d",
			showsText(win.w.Content(), words.T(words.ChangesTitle)), win.report.Chosen(), opened)
	}

	page := len(win.flow.Outcome().Report.Layers)
	pressLayer(t, win, page)
	if !showsText(win.w.Content(), words.T(words.ChangesStoresCard)) || showsText(win.w.Content(), words.T(words.ChangesLeafCard)) {
		t.Error("the page does not list the store that changed, or lists a certificate that did not")
	}
	choosePolish(t, win)
	win.settings.view.Tabs.Choose(0)
	if win.report.Chosen() != page || !showsText(win.w.Content(), inPolish(t, words.ChangesStoresCard)) {
		t.Errorf("in Polish the report stands on %d, want the page of what changed at %d, in Polish", win.report.Chosen(), page)
	}
}
