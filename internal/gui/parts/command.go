package parts

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// Command is a line for a person to read and copy - a command to run, or an
// address to paste - never a button that runs it (docs/26 section 7.3). The
// line sits on the sunken surface code is set on, and the only action beside
// it is Copy. copyButton nil is the Copy that copies this line.
func Command(command string, needsAdmin bool, elevation, caveat string, copyButton *Button) fyne.CanvasObject {
	if copyButton == nil {
		copyButton = CopyButton(command, false)
	}
	rows := []fyne.CanvasObject{codeBlock([]string{command}, copyButton)}
	if needsAdmin {
		rows = append(rows, RowTop(look.GapInline, 1,
			Chip(nil, words.T(words.NeedsAdmin), look.Surface),
			Middle(Para(CaptionMuted, elevation)),
		))
	}
	if caveat != "" {
		rows = append(rows, Para(CaptionMuted, caveat))
	}
	return Stack(look.GapInline, rows...)
}

// CommandLines is commands to run one after another: each on a line of its
// own on the sunken surface code is set on, a gap apart so a long one that
// wraps is not read as two, and one Copy for all of them, which puts them on
// the clipboard in this order with a line break between them, the way a
// terminal takes several commands from one paste. copied shows the Copy as it
// is just after a press, for the catalogue.
func CommandLines(lines []string, copied bool) fyne.CanvasObject {
	return codeBlock(lines, CopyButton(strings.Join(lines, lineBreak), copied))
}

// codeBlock is lines of code on the sunken surface with the Copy for them
// beside: one line stands level with the Copy, as a single command does, and
// several start at its top, where the eye looks for the first of them.
func codeBlock(lines []string, copyButton *Button) fyne.CanvasObject {
	codes := make([]fyne.CanvasObject, len(lines))
	for i, line := range lines {
		codes[i] = Code(Mono, line)
	}
	row := RowTop(look.GapInline, 0, Stack(look.GapRow, codes...), copyButton)
	if len(codes) == 1 {
		row = RowGrow(look.GapInline, 0, Middle(codes[0]), Middle(copyButton))
	}
	return Panel(look.Sunken, look.EdgeCard, look.RadiusControl, PadXY(look.InsetCell, look.InsetCell/2, row))
}

// CopyButton is the one action beside a line of code. A press puts line on the
// clipboard and says Copied for look.CopiedFor, then Copy again. copied
// shows it as it is just after a press, and stays so - for the catalogue.
func CopyButton(line string, copied bool) *Button {
	c := copierOf(line)
	if copied {
		c.Done()
	}
	return c.Button
}

// copierOf is the button CopyButton gives. The line is there already, so it
// never says Copying.
func copierOf(line string) *Copier {
	c := NewCopier(words.T(words.Copy))
	c.Fit(words.T(words.Copy), words.T(words.Copied))
	c.OnTapped = func() { c.put(line) }
	return c
}

// Copier is a button that copies: the clipboard, the word that says it
// happened, and the time after which it says what it copies again. CopyButton
// copies a line it is given. This one is for a text that is made after the
// press - OnTapped starts the making and calls Making, and what came of it is
// Put or Stopped.
//
// It is as wide as the widest of its words from the start, so what stands
// beside it does not move when they change (GUI rule 3).
type Copier struct {
	*Button
	label string
	back  *fyne.Animation
	// start runs the time the button says Copied. The toolkit's own in the
	// window; a test holds it to look at the button in between.
	start func(*fyne.Animation)
}

// NewCopier is a button that says label until it is pressed.
func NewCopier(label string) *Copier {
	c := &Copier{label: label, start: (*fyne.Animation).Start}
	c.Button = NewButton(Secondary, label, theme.ContentCopyIcon(), nil).
		Fit(label, words.T(words.Copying), words.T(words.Copied))
	return c
}

// Making is the button while the text is made.
func (c *Copier) Making() { c.say(words.T(words.Copying), theme.ContentCopyIcon()) }

// Stopped is the button as it was before the press, for a text that was not
// made.
func (c *Copier) Stopped() { c.say(c.label, theme.ContentCopyIcon()) }

// Done is the button just after the text went to the clipboard. It stays so,
// for the catalogue - Put is what the window calls.
func (c *Copier) Done() { c.say(words.T(words.Copied), theme.ConfirmIcon()) }

// Put puts text on the clipboard, with the line breaks text has on this
// system, and says so.
func (c *Copier) Put(text string) { c.put(strings.ReplaceAll(text, "\n", lineBreak)) }

func (c *Copier) put(text string) {
	if a := fyne.CurrentApp(); a != nil {
		a.Clipboard().SetContent(text)
	}
	c.Done()
	c.back = fyne.NewAnimation(look.CopiedFor, func(done float32) {
		if done == 1 {
			c.Stopped()
		}
	})
	c.back.Curve = fyne.AnimationLinear
	c.start(c.back)
}

// say sets the button's words and icon, and ends the time of the word before.
func (c *Copier) say(label string, icon fyne.Resource) {
	if c.back != nil {
		c.back.Stop()
		c.back = nil
	}
	c.Label, c.Icon = label, icon
	c.Refresh()
}
