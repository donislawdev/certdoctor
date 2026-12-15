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
