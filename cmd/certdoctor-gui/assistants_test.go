//go:build cgo

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// onAssistants is a window with its Settings screen shown, for an account whose
// home folder is the test's own.
func onAssistants(t *testing.T) (*window, *held, string) {
	t.Helper()
	win, h, _ := testWindow(t)
	home := t.TempDir()
	win.setup = testSetup()
	win.consent = consent.At(filepath.Join(home, assistants.FolderName, assistants.FileName), output.WritePermission, func(string) bool { return false })
	win.diagnosis.tabs.Choose(screens.PlaceSettings)
	return win, h, home
}

func allowed(t *testing.T, win *window) assistants.Permission {
	t.Helper()
	p, err := win.consent.Load()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWhatAPersonAllowsIsWhatIsKept follows one person down the card, and after
// each step looks at what the file holds and at what the card shows.
func TestWhatAPersonAllowsIsWhatIsKept(t *testing.T) {
	win, _, home := onAssistants(t)
	reports := filepath.Join(home, "reports")
	if err := os.Mkdir(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	v := win.settings.view.Assistants
	if v.Read.Checked || !v.Hosts.Disabled() || !v.Mask.Disabled() || !v.Folder.Disabled() || !v.Choose.Disabled() {
		t.Error("before anything is allowed the card shows otherwise")
	}
	hosts := []string{"shop.example.com", "*.example.com"}
	for _, step := range []struct {
		name string
		does func()
		want assistants.Permission
	}{
		{"diagnoses bring reading with them", func() { v.Diagnose.SetChecked(true) }, assistants.Permission{Read: true, Diagnose: true}},
		{"a list of hosts", func() { v.Hosts.SetText("Shop.example.com, *.example.com, ") }, assistants.Permission{Read: true, Diagnose: true, Hosts: hosts}},
		{"masking", func() { v.Mask.SetChecked(true) }, assistants.Permission{Read: true, Diagnose: true, Hosts: hosts, Redact: true}},
		{"a folder", func() { v.Folder.SetText(reports) }, assistants.Permission{Read: true, Diagnose: true, Hosts: hosts, Redact: true, Folder: reports}},
		{"no diagnoses", func() { v.Diagnose.SetChecked(false) }, assistants.Permission{Read: true, Hosts: hosts, Redact: true, Folder: reports}},
		{"nothing at all", func() { v.Read.SetChecked(false) }, assistants.Permission{Hosts: hosts, Redact: true}},
		{"diagnoses again", func() { v.Diagnose.SetChecked(true) }, assistants.Permission{Read: true, Diagnose: true, Hosts: hosts, Redact: true}},
		{"any host again", func() { v.Hosts.SetText("") }, assistants.Permission{Read: true, Diagnose: true, Redact: true}},
	} {
		step.does()
		if got := allowed(t, win); !reflect.DeepEqual(got, step.want) {
			t.Fatalf("%s: the file allows %+v, want %+v", step.name, got, step.want)
		}
		if v.Read.Checked != step.want.Read || v.Diagnose.Checked != step.want.Diagnose || v.Mask.Checked != step.want.Redact || v.Folder.Text != step.want.Folder ||
			v.Hosts.Disabled() == step.want.Diagnose || v.Folder.Disabled() == step.want.Read || v.Mask.Disabled() == step.want.Read {
			t.Errorf("%s: the card shows something else than the file allows", step.name)
		}
	}
	if win.keep.At() != "the settings file" || win.setup.keep.Settings.Folder != "" {
		t.Error("what assistants may do went into the window's own settings")
	}
}

// TestTheCardFollowsTheFile, which a person can change in a terminal while the
// window is open.
func TestTheCardFollowsTheFile(t *testing.T) {
	win, _, _ := onAssistants(t)
	v := win.settings.view.Assistants
	if _, err := win.consent.Change(func(assistants.Permission, error) (assistants.Permission, error) {
		return assistants.Permission{Read: true, Diagnose: true, Hosts: []string{"a.test"}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	win.goTo(screens.PlaceDiagnose)
	win.diagnosis.tabs.Choose(screens.PlaceSettings)
	if !v.Diagnose.Checked || v.Hosts.Text != "a.test" {
		t.Error("the card still shows what stood before")
	}
	v.Mask.SetChecked(true)
	if got := allowed(t, win); !reflect.DeepEqual(got, assistants.Permission{Read: true, Diagnose: true, Hosts: []string{"a.test"}, Redact: true}) {
		t.Errorf("one tick made it %+v", got)
	}

	if err := os.WriteFile(win.consent.Path(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	win.showSettings()
	if v.Read.Checked || !v.AllowNote.Refused() || !drawsText(v.AllowNote, words.T(words.AssistantsUnusable)) {
		t.Error("a damaged file is not said")
	}
	v.Read.SetChecked(true)
	if got := allowed(t, win); !got.Read || got.Diagnose || v.AllowNote.Refused() {
		t.Errorf("allowed anew over a damaged file, it is %+v", got)
	}
}

// TestWhatTheCardDoesNotTakeIsSaidUnderIt and changes nothing.
func TestWhatTheCardDoesNotTakeIsSaidUnderIt(t *testing.T) {
	win, _, home := onAssistants(t)
	v := win.settings.view.Assistants
	v.Diagnose.SetChecked(true)
	want := allowed(t, win)
	v.Hosts.SetText("https://shop.example.com")
	v.Folder.SetText(home)
	if !drawsText(v.HostsNote, words.T(words.AssistantsHostsRefused)) || !drawsText(v.FolderNote, words.T(words.AssistantsFolderRefused)) {
		t.Error("the fields do not say why they did not take what was typed")
	}
	if got := allowed(t, win); !reflect.DeepEqual(got, want) {
		t.Errorf("a refused text made it %+v", got)
	}
	win.redraw()
	v = win.settings.view.Assistants
	if v.Hosts.Text != "https://shop.example.com" || !v.HostsNote.Refused() || !v.FolderNote.Refused() {
		t.Error("the window drawn again lost what was typed, or why it is refused")
	}
	v.Hosts.SetText("shop.example.com")
	if v.HostsNote.Refused() || !slices.Equal(allowed(t, win).Hosts, []string{"shop.example.com"}) {
		t.Error("a corrected text is still refused")
	}

	// A disk that takes nothing: the tick goes back to what is true.
	win.consent = consent.At(win.consent.Path(), func(string, []byte) error { return errors.New("the disk is full") }, func(string) bool { return false })
	v.Read.SetChecked(false)
	if !v.Read.Checked || !v.AllowNote.Refused() || !allowed(t, win).Read {
		t.Error("a change that was not written is shown as made")
	}
}

// TestAFolderTypedAfterEverythingWasTakenBackGivesNothing: "certdoctor mcp deny"
// in a terminal is not undone by a field of a card that had not seen it yet.
func TestAFolderTypedAfterEverythingWasTakenBackGivesNothing(t *testing.T) {
	win, _, home := onAssistants(t)
	reports := filepath.Join(home, "reports")
	if err := os.Mkdir(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	v := win.settings.view.Assistants
	v.Read.SetChecked(true)
	if _, err := win.consent.Change(func(p assistants.Permission, _ error) (assistants.Permission, error) { return p.Reading(false), nil }); err != nil {
		t.Fatal(err)
	}
	v.Folder.SetText(reports)
	if got := allowed(t, win); got.Read || got.Folder != "" {
		t.Errorf("a folder typed made it %+v", got)
	}
	if v.Read.Checked || v.Folder.Text != "" || !v.Folder.Disabled() {
		t.Error("the card does not show that everything was taken back")
	}
}

// TestAFolderAskedForIsTheAssistants - chosen in the system's window, and a tick
// made while it is open ends the question rather than being undone by it.
func TestAFolderAskedForIsTheAssistants(t *testing.T) {
	win, _, home := onAssistants(t)
	reports := filepath.Join(home, "reports")
	if err := os.Mkdir(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	var answer func(chooser.Answer)
	win.ask = func(_ context.Context, q chooser.Question, done func(chooser.Answer)) {
		if q.Title != words.T(words.AssistantsFolderTitle) {
			t.Errorf("the system was asked for %q", q.Title)
		}
		answer = done
	}
	v := win.settings.view.Assistants
	v.Read.SetChecked(true)
	v.Choose.Tapped(nil)
	if !v.Folder.Disabled() || v.Choose.Label != words.T(words.Cancel) {
		t.Error("the card does not show that it waits for a folder")
	}
	answer(chooser.Answer{Path: reports})
	if got := allowed(t, win); got.Folder != reports || win.keep.Settings.Folder != "" {
		t.Errorf("the folder chosen made it %+v", got)
	}
	v.Folder.SetText("")
	v.Choose.Tapped(nil)
	v.Read.SetChecked(false)
	answer(chooser.Answer{Path: reports})
	if got := allowed(t, win); got.Read || got.Folder != "" || !v.Folder.Disabled() {
		t.Errorf("an answer nobody waited for made it %+v", got)
	}
}

// TestTheSetupOfAnAppIsTheCommandLines: the window asks for it and copies it as
// it came, and says where it goes in words of its own.
func TestTheSetupOfAnAppIsTheCommandLines(t *testing.T) {
	win, h, _ := onAssistants(t)
	v := win.settings.view.Assistants
	seen := map[string]bool{}
	for i, app := range assistants.Apps() {
		v.App.Tapped(nil)
		for range i {
			win.w.Canvas().Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyDown})
		}
		win.w.Canvas().Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
		said := wordsIn(v.AppNote)
		if win.settings.assistants.app != i || !strings.Contains(said, namedUnder(app)) {
			t.Errorf("%s: the line under it says %q", app.ID, said)
		}
		seen[said] = true
		v.Copy.Tapped(nil)
		run := h.runs[len(h.runs)-1]
		if !slices.Equal(run.args, app.SetupArgs()) || run.input != nil {
			t.Errorf("%s was asked for with %q", app.ID, run.args)
		}
		run.done(child.Process{Out: []byte("setup of " + app.ID + "\n")})
		if got := fyne.CurrentApp().Clipboard().Content(); !strings.HasPrefix(got, "setup of "+app.ID) {
			t.Errorf("the clipboard holds %q", got)
		}
	}
	if len(seen) != len(assistants.Apps()) {
		t.Errorf("%d apps are told apart by %d lines", len(assistants.Apps()), len(seen))
	}
	v.Copy.Tapped(nil)
	h.runs[len(h.runs)-1].done(child.Process{Code: 3, Printed: []byte("certdoctor: the path holds a character no terminal takes")})
	if win.notice == nil || !showsText(win.notice.Content, words.T(words.AssistantsCopyFailed)) {
		t.Error("a setup that was not made is not said")
	}
}

// namedUnder is what the line under app has to name: its file, or itself.
func namedUnder(app assistants.App) string {
	switch {
	case app.File != "":
		return app.File
	case app.Way() == assistants.FillIn:
		return "argument"
	}
	return app.Name
}

// wordsIn is every word drawn in o.
func wordsIn(o fyne.CanvasObject) string {
	var all []string
	for _, x := range everything(o) {
		all = append(all, textOf(x))
	}
	return strings.Join(all, "")
}
