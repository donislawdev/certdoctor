//go:build cgo

package main

import (
	"slices"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/lang"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// inEnglishAfter puts the language back for the tests after this one: the
// window's words are the whole program's.
func inEnglishAfter(t *testing.T) {
	t.Cleanup(func() { _ = speak(words.English) })
}

// choosePolish presses Polski on the Settings screen.
func choosePolish(t *testing.T, win *window) {
	t.Helper()
	win.goTo(screens.PlaceSettings)
	win.settings.view.Language.Choose(slices.Index(screens.Languages(), words.Polish))
	if words.Spoken() != words.Polish {
		t.Fatal("choosing Polski left the window speaking another language")
	}
}

// inPolish is the Polish of key, as the window shows it now - and fails when
// it is the English, which would let a screen left undrawn pass.
func inPolish(t *testing.T, key words.Key) string {
	t.Helper()
	polish := words.T(key)
	if err := words.Speak(words.English); err != nil {
		t.Fatal(err)
	}
	english := words.T(key)
	if err := words.Speak(words.Polish); err != nil {
		t.Fatal(err)
	}
	if polish == english {
		t.Fatalf("%q is the same in both languages, so it proves nothing", polish)
	}
	return polish
}

// TestALanguageChosenIsSpokenAtOnceAndNothingIsLost changes the language with
// a report open on a layer a person chose, a tool with an answer and another
// with something typed, and Settings scrolled down with a value it refused:
// every screen is in Polish, and all of that is still there.
func TestALanguageChosenIsSpokenAtOnceAndNothingIsLost(t *testing.T) {
	inEnglishAfter(t)
	win, h := reported(t)
	layer := (win.report.Chosen() + 1) % len(win.flow.Outcome().Report.Layers)
	pressLayer(t, win, layer)

	win.goTo(screens.PlaceTools)
	tools := win.tools.view
	tools.List.Choose("jwt")
	tools.Pages["jwt"].Inputs["token"].SetText("eyJ.eyJ.sig")
	tools.Pages["jwt"].Run.OnTapped()
	h.runs[len(h.runs)-1].done(child.Process{Out: []byte(toolAnswer)})
	tools.Pages["cert"].Inputs["certificates"].SetText("typed and not read")

	win.goTo(screens.PlaceSettings)
	win.settings.view.Typed["timeout"].SetText("soon")
	win.settings.view.Page.ScrollToOffset(fyne.NewPos(0, 40))
	choosePolish(t, win)

	if !showsText(win.w.Content(), inPolish(t, words.SettingsLead)) {
		t.Error("Settings is not in Polish")
	}
	v := win.settings.view
	if v.Typed["timeout"].Text != "soon" || !v.OptionNotes["timeout"].Refused() || v.Page.Offset.Y != 40 {
		t.Errorf("Settings came back with %q in the limit, refused %v, scrolled to %v",
			v.Typed["timeout"].Text, v.OptionNotes["timeout"].Refused(), v.Page.Offset.Y)
	}
	if got := lang.L("Cut"); got != "Wytnij" {
		t.Errorf("the toolkit says %q for Cut under a Polish window", got)
	}

	v.Tabs.Choose(screens.PlaceDiagnose)
	if !showsText(win.w.Content(), inPolish(t, words.LayersHead)) || win.report.Chosen() != layer {
		t.Errorf("the report is not in Polish, or stands on layer %d, not the %d chosen", win.report.Chosen(), layer)
	}
	win.goTo(screens.PlaceTools)
	tools = win.tools.view
	if tools.Shown() != "jwt" || tools.Pages["jwt"].Inputs["token"].Text != "eyJ.eyJ.sig" ||
		!showsText(win.w.Content(), "Valid for 50 minutes more.") || !showsText(win.w.Content(), inPolish(t, words.ToolChecks)) {
		t.Error("the tool shown lost its input or its answer, or is not in Polish")
	}
	if tools.Pages["cert"].Inputs["certificates"].Text != "typed and not read" {
		t.Error("what was typed into the tool not shown is lost")
	}
	win.goTo(screens.PlaceDiagnose)
	win.back()
	if win.form.Address.Text != "https://example.com" || !showsText(win.w.Content(), inPolish(t, words.StartTitle)) {
		t.Errorf("the form came back with %q", win.form.Address.Text)
	}
}

// pressLayer chooses the layer at i on the report's list.
func pressLayer(t *testing.T, win *window, i int) {
	t.Helper()
	win.report.Choose(i)
	if win.report.Chosen() != i {
		t.Fatalf("the report stands on layer %d, want %d", win.report.Chosen(), i)
	}
}

// TestARunGoesOnThroughAChangeOfLanguage - a diagnosis and a tool under way
// when the language changes are still running on their new screens, and their
// answers land there.
func TestARunGoesOnThroughAChangeOfLanguage(t *testing.T) {
	inEnglishAfter(t)
	win, h, _ := testWindow(t)
	win.form.Address.SetText("https://example.com")
	win.diagnose()
	win.goTo(screens.PlaceTools)
	win.tools.view.List.Choose("jwt")
	win.tools.view.Pages["jwt"].Inputs["token"].SetText("eyJ.eyJ.sig")
	win.tools.view.Pages["jwt"].Run.OnTapped()
	choosePolish(t, win)

	if win.flow.Phase() != flow.Running || win.clock == nil || h.runs[0].ctx.Err() != nil {
		t.Fatal("changing the language ended the run")
	}
	win.goTo(screens.PlaceDiagnose)
	if findButton(win.w.Content(), inPolish(t, words.Cancel)) == nil {
		t.Error("the running screen is not in Polish")
	}
	win.tick()
	win.goTo(screens.PlaceTools)
	p := win.tools.view.Pages["jwt"]
	if !p.Run.Disabled() || !showsText(win.w.Content(), inPolish(t, words.ToolRunning)) {
		t.Error("the tool under way is not shown running")
	}
	h.runs[1].done(child.Process{Out: []byte(toolAnswer)})
	if !showsText(win.w.Content(), "Valid for 50 minutes more.") || p.Run.Disabled() {
		t.Error("the answer of the tool did not land on its new page")
	}
	h.runs[0].done(child.Process{Missing: true})
	choosePolishAgain(win)
	win.goTo(screens.PlaceDiagnose)
	if win.flow.Phase() != flow.Troubled || findButton(win.w.Content(), words.T(words.Back)) == nil {
		t.Error("the trouble is not on the screen after the language changed over it")
	}
}

// choosePolishAgain goes to English and back, so every screen is drawn again.
func choosePolishAgain(win *window) {
	win.goTo(screens.PlaceSettings)
	for _, l := range []words.Language{words.English, words.Polish} {
		win.settings.view.Language.Choose(slices.Index(screens.Languages(), l))
	}
}

// TestTheKeyboardStaysOnTheChoiceMadeWithIt - the screen drawn again under a
// person using the keyboard leaves them where they were, and lights nothing
// for one who used the pointer.
func TestTheKeyboardStaysOnTheChoiceMadeWithIt(t *testing.T) {
	inEnglishAfter(t)
	t.Setenv(scaleVariable, "")
	win, _, _ := onSettings(t)
	win.settings.view.Text.Focus(win.w.Canvas())
	win.settings.view.Text.Choose(1)
	if !win.settings.view.Text.Holds(win.w.Canvas().Focused()) {
		t.Errorf("after a size chosen the keyboard is on %v", win.w.Canvas().Focused())
	}
	win.settings.view.Language.Focus(win.w.Canvas())
	win.settings.view.Language.Choose(slices.Index(screens.Languages(), words.Polish))
	if !win.settings.view.Language.Holds(win.w.Canvas().Focused()) {
		t.Errorf("after a language chosen the keyboard is on %v", win.w.Canvas().Focused())
	}
	win.w.Canvas().Unfocus()
	win.settings.view.Text.Choose(0)
	if held := win.w.Canvas().Focused(); held != nil {
		t.Errorf("a size chosen with the pointer gave the keyboard to %v", held)
	}
}

// TestTheTextSizeIsTheToolkitsScale - the size chosen is handed to the toolkit
// as a scale, the usual one leaves the toolkit alone, and one the person set
// outside the window is neither touched nor offered.
func TestTheTextSizeIsTheToolkitsScale(t *testing.T) {
	t.Setenv(scaleVariable, "")
	win, _, _ := onSettings(t)
	last := len(settings.TextSizes) - 1
	win.settings.view.Text.Choose(last)
	if got := environment(scaleVariable); got != "1.500" {
		t.Errorf("text at %d percent is a scale of %q", settings.TextSizes[last], got)
	}
	win.settings.view.Text.Choose(0)
	if got := environment(scaleVariable); got != "" {
		t.Errorf("text at its usual size leaves the scale at %q", got)
	}

	t.Setenv(scaleVariable, "1.25")
	win.scale = scaleFound()
	win.keep.Text = 150
	win.redraw()
	if win.settings.view.Text != nil || !showsText(win.w.Content(), words.T(words.SettingsTextTheirs)) {
		t.Error("the size a person set outside the window is offered to be chosen in it")
	}
	win.rescale()
	if got := environment(scaleVariable); got != "1.25" {
		t.Errorf("the size a person set outside the window became %q", got)
	}
}

// TestLargerTextTakesNoMoreOfTheScreen - the window opens as large on the
// screen at any size of its text, until it would be less than it may be made.
func TestLargerTextTakesNoMoreOfTheScreen(t *testing.T) {
	usual := fyne.NewSize(look.WindowWidth, look.WindowHeight)
	if got := (textScale{}).within(usual, 110); got.Width*1.1 > usual.Width+1 || got.Height*1.1 > usual.Height+1 || got.Width >= usual.Width {
		t.Errorf("at 110 percent the window opens %v", got)
	}
	if got := (textScale{}).within(usual, 150); got.Width != look.WindowMinWidth || got.Height != look.WindowMinHeight {
		t.Errorf("at 150 percent the window opens %v, want the smallest it may be", got)
	}
	if got := (textScale{theirs: true}).within(usual, 150); got != usual {
		t.Errorf("under a size set outside the window it opens %v", got)
	}
}
