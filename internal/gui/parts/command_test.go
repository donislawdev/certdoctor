package parts

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"

	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TestSeveralCommandsAreShownApartAndCopiedTogether draws commands to run one
// after another and presses their one Copy: each command is a text of its
// own - so a long one that wraps is not read as two - and the clipboard holds
// all of them in their order with a line break between, the way a terminal
// takes them from one paste.
func TestSeveralCommandsAreShownApartAndCopiedTogether(t *testing.T) {
	newApp(t)
	lines := []string{`certutil -addstore Root "C:\ca.pem"`, `cmd /c copy /b "C:\b.crt"+"C:\ca.pem" "C:\b.crt"`}
	block := CommandLines(lines, false)
	test.NewTempWindow(t, block)
	if shown := textsUnder(block); !strings.Contains(shown, lines[0]+"\n"+lines[1]+"\n") {
		t.Fatalf("the commands are not one text each, in order - drawn: %q", shown)
	}
	copyButton := buttonUnder(block)
	if copyButton == nil || copyButton.Label != words.T(words.Copy) {
		t.Fatalf("no Copy beside the commands: %v", copyButton)
	}
	copyButton.Tapped(nil)
	if got, want := fyne.CurrentApp().Clipboard().Content(), lines[0]+lineBreak+lines[1]; got != want {
		t.Fatalf("the clipboard holds %q, want %q", got, want)
	}
}

// buttonUnder is the first button drawn under o.
func buttonUnder(o fyne.CanvasObject) *Button {
	if b, ok := o.(*Button); ok {
		return b
	}
	if c, ok := o.(*fyne.Container); ok {
		for _, child := range c.Objects {
			if b := buttonUnder(child); b != nil {
				return b
			}
		}
	}
	return nil
}

// TestAButtonThatCopiesWhatIsMadeAfterThePress goes through its words: what it
// copies, Copying while the text is made, Copied once it is on the clipboard
// with this system's line breaks, and what it copies again - after its time, or
// when no text came. Nothing beside it moves in between.
func TestAButtonThatCopiesWhatIsMadeAfterThePress(t *testing.T) {
	newApp(t)
	const label = "Copy for a ticket"
	c := NewCopier(label)
	var shown *fyne.Animation
	c.start = func(a *fyne.Animation) { shown = a }
	wide := c.MinSize().Width
	says := func(when, want string) {
		t.Helper()
		if c.Label != want || c.MinSize().Width != wide {
			t.Errorf("%s the button says %q and is %v wide, want %q and %v", when, c.Label, c.MinSize().Width, want, wide)
		}
	}

	c.Making()
	says("while the text is made", words.T(words.Copying))
	c.Stopped()
	says("when none came", label)
	c.Put("one\ntwo\n")
	says("just after", words.T(words.Copied))
	if got, want := fyne.CurrentApp().Clipboard().Content(), "one"+lineBreak+"two"+lineBreak; got != want {
		t.Errorf("the clipboard holds %q, want %q", got, want)
	}
	shown.Tick(0.5)
	says("half of the time later", words.T(words.Copied))
	shown.Tick(1)
	says("once the time is over", label)

	// Pressed again while it says Copied: the time of the first press no longer
	// ends the word of the second.
	c.Put("three")
	c.Making()
	if c.back != nil {
		t.Error("the time of the press before still runs")
	}
}
