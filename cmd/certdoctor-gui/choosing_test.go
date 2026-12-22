//go:build cgo

package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/chooser"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// system stands in for the system's folder window: it keeps the question it is
// handed, and the test answers when it chooses.
type system struct {
	asked    context.Context
	question chooser.Question
	done     func(chooser.Answer)
	times    int
}

func (s *system) ask(asked context.Context, question chooser.Question, done func(chooser.Answer)) {
	s.asked, s.question, s.done = asked, question, done
	s.times++
}

// choosingIn is a save dialog over the example report with Choose pressed in
// folder, and the system it asked.
func choosingIn(t *testing.T, folder string) (*window, *saveDialog, *system) {
	t.Helper()
	win, _ := reported(t)
	s := &system{}
	win.ask = s.ask
	win.prefs.SetString(lastFolder, folder)
	win.saveAs(request.SaveFormats[0])
	win.saving.view.Choose.Tapped(nil)
	if s.times != 1 {
		t.Fatalf("Choose asked the system %d time(s), want once", s.times)
	}
	return win, win.saving, s
}

// usable is what of a save dialog a person can press or type into now.
func usable(d *saveDialog) map[string]bool {
	is := map[string]bool{}
	for name, part := range map[string]fyne.Disableable{"Folder": d.view.Folder, "Name": d.view.Name,
		"Choose": d.view.Choose, "Cancel": d.view.Cancel, "Save": d.view.Save} {
		is[name] = !part.Disabled()
	}
	return is
}

// TestChooseAsksTheSystemForTheFolder - what the system is asked, that the
// dialog says it waits and lets nothing but Cancel be used meanwhile, and that
// the folder chosen ends in the field with the keyboard back on Choose.
func TestChooseAsksTheSystemForTheFolder(t *testing.T) {
	folder := t.TempDir()
	win, d, s := choosingIn(t, folder)
	if want := (chooser.Question{Title: words.T(words.SaveChooseTitle), In: folder}); s.question != want {
		t.Errorf("the system was asked %+v, want %+v", s.question, want)
	}
	if !showsText(win.w.Canvas().Overlays().Top(), words.T(words.SaveChoosing)) {
		t.Error("the dialog does not say it waits for the system's folder window")
	}
	for name, is := range usable(d) {
		if is != (name == "Cancel") {
			t.Errorf("while the system is asked, that %s can be used is %v", name, is)
		}
	}

	chosen := filepath.Join(folder, "a+b %20")
	s.done(chooser.Answer{Path: chosen})
	if d.view.Folder.Text != chosen {
		t.Errorf("the folder is %q, and %q was chosen", d.view.Folder.Text, chosen)
	}
	if win.w.Canvas().Focused() != d.view.Choose {
		t.Errorf("the keyboard is on %v, want Choose, where it was", win.w.Canvas().Focused())
	}
	for name, is := range usable(d) {
		if !is {
			t.Errorf("%s cannot be used once the folder is chosen", name)
		}
	}
	if s.asked.Err() == nil {
		t.Error("the question answered was not let go of")
	}
	if showsText(win.w.Canvas().Overlays().Top(), words.T(words.SaveChoosing)) {
		t.Error("the dialog still says it waits")
	}
}

// TestAMindChangedLeavesTheDialogAsItWas - closing the system's window without
// choosing keeps the folder, and with it the question the dialog was asking.
func TestAMindChangedLeavesTheDialogAsItWas(t *testing.T) {
	win, _ := reported(t)
	s := &system{}
	win.ask = s.ask
	folder := t.TempDir()
	win.prefs.SetString(lastFolder, folder)
	win.present = func(string) bool { return true }
	win.saveAs(request.SaveFormats[0])
	d := win.saving
	d.view.Save.Tapped(nil)
	if d.saving.Step() != flow.SaveTaken {
		t.Fatalf("Save over a file in the way left the dialog at %d", d.saving.Step())
	}
	d.view.Choose.Tapped(nil)
	s.done(chooser.Answer{})
	if d.view.Folder.Text != folder || d.saving.Step() != flow.SaveTaken || d.view.Save.Label != words.T(words.SaveReplace) {
		t.Errorf("after a mind changed the dialog is at %d in %q with %q on its button, want it as it was",
			d.saving.Step(), d.view.Folder.Text, d.view.Save.Label)
	}
}

// TestAnAnswerNobodyWaitsForIsDropped - Cancel stops waiting and keeps the
// dialog, closing the window ends the question with it, and the answer that
// comes afterwards changes nothing.
func TestAnAnswerNobodyWaitsForIsDropped(t *testing.T) {
	folder := t.TempDir()
	win, d, s := choosingIn(t, folder)
	d.view.Cancel.Tapped(nil)
	if s.asked.Err() == nil {
		t.Error("Cancel left the system asked")
	}
	if win.saving != d || !usable(d)["Choose"] {
		t.Fatal("Cancel put the dialog away, or left it waiting")
	}
	s.done(chooser.Answer{Path: filepath.Join(folder, "late")})
	if d.view.Folder.Text != folder {
		t.Errorf("an answer that came after Cancel changed the folder to %q", d.view.Folder.Text)
	}
	before := len(win.w.Canvas().Overlays().List())
	s.done(chooser.Answer{Unanswered: true})
	if got := len(win.w.Canvas().Overlays().List()); got != before {
		t.Error("a question left opened the toolkit's folder dialog")
	}

	d.view.Choose.Tapped(nil)
	win.closed()
	if s.times != 2 || s.asked.Err() == nil {
		t.Errorf("asked %d time(s), and closing the window left the system asked: %v", s.times, s.asked.Err() == nil)
	}
	s.done(chooser.Answer{Path: filepath.Join(folder, "late")})
	if d.view.Folder.Text != folder {
		t.Error("an answer that came after the window closed was still written")
	}
}

// TestOnlyAFolderThatIsThereIsStartedIn - the system's window and the
// toolkit's both open where they choose rather than nowhere.
func TestOnlyAFolderThatIsThereIsStartedIn(t *testing.T) {
	folder := t.TempDir()
	if got, at := folderTyped(" " + folder + " "); got != folder || at == nil {
		t.Errorf("%q with spaces round it is read as %q", folder, got)
	}
	for name, typed := range map[string]string{"nothing": "", "not a whole path": "reports",
		"a folder that is gone": filepath.Join(folder, "gone")} {
		if got, at := folderTyped(typed); got != "" || at != nil {
			t.Errorf("%s: %q is started in as %q", name, typed, got)
		}
	}
}

// TestAQuestionLeftIsStillHandedBack runs the program's own port, askBeside,
// with a question that was left before it was put - the one it can be asked
// here without a window appearing on the screen of whoever runs this.
func TestAQuestionLeftIsStillHandedBack(t *testing.T) {
	testWindow(t)
	asked, leave := context.WithCancel(context.Background())
	leave()
	answered := make(chan chooser.Answer, 1)
	askBeside(asked, chooser.Question{Title: words.T(words.SaveChooseTitle), In: "reports"},
		func(answer chooser.Answer) { answered <- answer })
	select {
	case got := <-answered:
		if got.Path != "" {
			t.Errorf("a question nobody asks was answered with %q", got.Path)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the question was not handed back in twenty seconds")
	}
}
