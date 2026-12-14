//go:build cgo

package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TestTheAuthoritysCertificateIsSavedFromTheReport drives Save the
// authority's certificate the way a person does (ADR166 point 4): the button
// on the example report, whose python command waits for the file, the dialog
// in the folder last saved to, the same diagnosis again with --save-ca and its
// time on the dialog, Cancel and its late answer, and the report of the run
// that saved the file in the place of the first - saying where the file is,
// without the button.
func TestTheAuthoritysCertificateIsSavedFromTheReport(t *testing.T) {
	win, h := reported(t)
	// The window's clock at the real time, so a run's deadline lies ahead of
	// the context that holds it: only then is a run that ended ended by
	// Cancel, or by the answer that came, and not by a clock in the past.
	now := time.Now()
	win.now = func() time.Time { return now }
	folder := t.TempDir()
	win.prefs.SetString(lastFolder, folder)
	button := buttonIn(win.w.Content(), words.T(words.AuthorityButton))
	if button == nil {
		t.Fatal("the example report has no Save the authority's certificate")
	}
	button.Tapped(nil)
	d := win.saving
	name := "certdoctor-example.com-authority.pem"
	if d == nil || d.view.Folder.Text != folder || d.view.Name.Text != name {
		t.Fatalf("the dialog opened as %+v, want %q in %q", d, name, folder)
	}

	d.view.Save.Tapped(nil)
	path := filepath.Join(folder, name)
	first := h.runs[len(h.runs)-1]
	if want := []string{"--json", "--save-ca=" + path, "--", "https://example.com"}; len(h.runs) != 2 || !slices.Equal(first.args, want) {
		t.Fatalf("Save started %d run(s), the last asked %q, want %q", len(h.runs)-1, first.args, want)
	}
	if deadline, ok := first.ctx.Deadline(); !ok || !deadline.Equal(win.now().Add(60*time.Second+flow.Grace)) || first.input != nil {
		t.Errorf("the run ends at %v (%v) and was handed %d byte(s)", deadline, ok, len(first.input))
	}
	if d.view.Cancel.Disabled() || !d.view.Save.Disabled() || d.clock == nil {
		t.Fatal("while the diagnosis runs again, Cancel cannot be pressed, Save can, or no clock moves its time")
	}

	d.view.Cancel.Tapped(nil)
	if first.ctx.Err() == nil || d.clock != nil || win.saving != d || d.saving.Step() != flow.SaveAsking {
		t.Fatalf("Cancel left the run %v, the clock %v, the dialog at %d", first.ctx.Err(), d.clock, d.saving.Step())
	}
	d.view.Save.Tapped(nil)
	if len(h.runs) != 3 || d.saving.Step() != flow.SaveWriting {
		t.Fatalf("Save after Cancel started %d run(s) and left the dialog at %d, want a run again", len(h.runs)-2, d.saving.Step())
	}
	second := h.runs[len(h.runs)-1]
	first.done(flow.Process{Out: exampleReport(t), Code: 4})
	if second.ctx.Err() != nil || d.saving.Step() != flow.SaveWriting {
		t.Fatalf("the late answer of the cancelled run left the run after it %v and the dialog at %d", second.ctx.Err(), d.saving.Step())
	}

	second.done(flow.Process{Out: exampleReport(t), Code: 4})
	if win.saving != nil || second.ctx.Err() == nil || win.flow.Outcome().Saved != path || win.prefs.String(lastFolder) != folder {
		t.Fatalf("the file saved left the dialog %v, the run %v, the report saying %q", win.saving, second.ctx.Err(), win.flow.Outcome().Saved)
	}
	if buttonIn(win.w.Content(), words.T(words.AuthorityButton)) != nil {
		t.Error("the report of the run that saved the file still offers to save it")
	}
	if !slices.ContainsFunc(everything(win.w.Content()), func(o fyne.CanvasObject) bool { return textOf(o) == path }) {
		t.Errorf("the report does not say the file is at %s", path)
	}
}

// everything is o and every object inside it, a widget as its renderer draws
// it - the trust matrix's card and the command in it are widgets.
func everything(o fyne.CanvasObject) []fyne.CanvasObject {
	all := []fyne.CanvasObject{o}
	switch x := o.(type) {
	case *fyne.Container:
		for _, child := range x.Objects {
			all = append(all, everything(child)...)
		}
	case *parts.Scroll:
		all = append(all, everything(x.Content)...)
	case *widget.RichText:
		// words, with nothing inside them to walk
	case fyne.Widget:
		for _, child := range test.WidgetRenderer(x).Objects() {
			all = append(all, everything(child)...)
		}
	}
	return all
}

// buttonIn is the button labelled label anywhere in o, or nil.
func buttonIn(o fyne.CanvasObject, label string) *parts.Button {
	for _, x := range everything(o) {
		if b, ok := x.(*parts.Button); ok && b.Label == label {
			return b
		}
	}
	return nil
}

// textOf is the words of a piece of text, its segments together.
func textOf(o fyne.CanvasObject) string {
	r, ok := o.(*widget.RichText)
	if !ok {
		return ""
	}
	var b strings.Builder
	for _, s := range r.Segments {
		if t, ok := s.(*widget.TextSegment); ok {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}
