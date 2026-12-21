package parts

import (
	"strings"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
)

// Style is a rung of the ladder of type together with its ink. Every word on
// screen is set in one of these and nothing else.
type Style int

const (
	Title Style = iota
	Heading
	Lead
	Body
	BodyMuted
	Strong
	Caption
	CaptionMuted
	CaptionStrong
	Mono
	MonoMuted
)

type rung struct {
	size fyne.ThemeSizeName
	ink  look.Role
	bold bool
	mono bool
}

var ladder = map[Style]rung{
	Title:         {theme.SizeNameHeadingText, look.Ink, true, false},
	Heading:       {theme.SizeNameSubHeadingText, look.Ink, true, false},
	Lead:          {look.SizeLead, look.Ink, false, false},
	Body:          {theme.SizeNameText, look.Ink, false, false},
	BodyMuted:     {theme.SizeNameText, look.InkMuted, false, false},
	Strong:        {theme.SizeNameText, look.Ink, true, false},
	Caption:       {theme.SizeNameCaptionText, look.Ink, false, false},
	CaptionMuted:  {theme.SizeNameCaptionText, look.InkMuted, false, false},
	CaptionStrong: {theme.SizeNameCaptionText, look.InkMuted, true, false},
	Mono:          {look.SizeMono, look.Ink, false, true},
	MonoMuted:     {look.SizeMono, look.InkMuted, false, true},
}

// Text is one line that does not wrap.
func Text(s Style, words string) fyne.CanvasObject {
	return tight(rich(s, words, "", fyne.TextWrapOff, fyne.TextTruncateOff, fyne.TextAlignLeading))
}

// Para is text that wraps at word boundaries to the width it is given.
func Para(s Style, words string) fyne.CanvasObject {
	return tight(rich(s, words, "", fyne.TextWrapWord, fyne.TextTruncateOff, fyne.TextAlignLeading))
}

// Code is text that wraps anywhere, for a command - which has no word
// boundaries worth keeping and must never be cut short.
func Code(s Style, words string) fyne.CanvasObject {
	return tight(rich(s, words, "", fyne.TextWrapBreak, fyne.TextTruncateOff, fyne.TextAlignLeading))
}

// pathBreaks are the characters a path or a name may be broken after: the
// two separators of a path, and the two that join the words of a name.
const pathBreaks = `\/_-`

// Path is a path, or a list of names, that wraps only after a separator or at
// a space, and is never cut short - OBS218 (a). Broken anywhere it read as two
// other names: "NODE_USE_SYS" over "TEM_CA", "jdk-26.0.2" over ".1".
//
// HOW: one inline segment for each piece that ends at a separator. The toolkit
// breaks a line only at a space, but a segment that does not fit in what is
// left of a line starts the next one (fyne v2.8.5, widget/richtext.go,
// wrapWordLines). A piece wider than a whole line is still broken inside, so
// nothing runs past the edge.
func Path(s Style, words string) fyne.CanvasObject {
	r := rich(s, "", "", fyne.TextWrapWord, fyne.TextTruncateOff, fyne.TextAlignLeading)
	style := r.Segments[0].(*widget.TextSegment).Style
	style.Inline = true
	r.Segments = nil
	for _, piece := range pathPieces(words) {
		r.Segments = append(r.Segments, &widget.TextSegment{Text: piece, Style: style})
	}
	return tight(r)
}

// pathPieces cuts words after every character in pathBreaks. Put back
// together, the pieces are words again, and there is always at least one.
func pathPieces(words string) []string {
	var pieces []string
	start := 0
	for i, r := range words {
		if strings.ContainsRune(pathBreaks, r) {
			end := i + utf8.RuneLen(r)
			pieces = append(pieces, words[start:end])
			start = end
		}
	}
	if start < len(words) || len(pieces) == 0 {
		pieces = append(pieces, words[start:])
	}
	return pieces
}

// Clip is one line that ends in an ellipsis when it does not fit.
func Clip(s Style, words string) fyne.CanvasObject {
	return tight(rich(s, words, "", fyne.TextWrapOff, fyne.TextTruncateEllipsis, fyne.TextAlignLeading))
}

// Number is one line set against the trailing edge, for a column of figures.
func Number(s Style, words string) fyne.CanvasObject {
	return tight(rich(s, words, "", fyne.TextWrapOff, fyne.TextTruncateOff, fyne.TextAlignTrailing))
}

// Changing is one line that does not wrap and that a screen sets again while
// it stands - the time a run has taken. Set in place, so nothing around it is
// built again and nothing loses its state (GUI rule 3). A widget, because the
// toolkit draws a container or a widget and nothing that only wraps one.
type Changing struct {
	widget.BaseWidget
	text  *widget.RichText
	shown fyne.CanvasObject
}

// NewChanging is a changing line in style s, showing words.
func NewChanging(s Style, words string) *Changing {
	text := rich(s, words, "", fyne.TextWrapOff, fyne.TextTruncateOff, fyne.TextAlignLeading)
	c := &Changing{text: text, shown: tight(text)}
	c.ExtendBaseWidget(c)
	return c
}

// Set shows words, and does nothing when they are the ones shown.
func (c *Changing) Set(words string) {
	segment := c.text.Segments[0].(*widget.TextSegment)
	if segment.Text == words {
		return
	}
	segment.Text = words
	c.text.Refresh()
	c.Refresh()
}

// Words are the words shown.
func (c *Changing) Words() string { return c.text.Segments[0].(*widget.TextSegment).Text }

func (c *Changing) CreateRenderer() fyne.WidgetRenderer { return widget.NewSimpleRenderer(c.shown) }

// Inked is one line in a style's size and weight but another ink - the word
// of a badge, in the hue of its status.
func Inked(s Style, ink look.Role, words string) fyne.CanvasObject {
	return tight(rich(s, words, ink, fyne.TextWrapOff, fyne.TextTruncateOff, fyne.TextAlignLeading))
}

func rich(s Style, words string, ink look.Role, wrap fyne.TextWrap, cut fyne.TextTruncation, align fyne.TextAlign) *widget.RichText {
	r := ladder[s]
	if ink == "" {
		ink = r.ink
	}
	t := widget.NewRichText(&widget.TextSegment{
		Text: words,
		Style: widget.RichTextStyle{
			ColorName: fyne.ThemeColorName(ink),
			SizeName:  r.size,
			TextStyle: fyne.TextStyle{Bold: r.bold, Monospace: r.mono},
			Alignment: align,
		},
	})
	t.Wrapping = wrap
	t.Truncation = cut
	return t
}

// tight sets text without the room the toolkit keeps round it, which is the
// room of a box to type in. Text on its own keeps none, so the distances
// between words and the things beside them are the ones look names.
//
// IT TAKES THE ROOM BACK BY LAYOUT, NOT BY A THEME OVERRIDE, and that is a
// measured decision. Until 2026-11-12 every text sat in a ThemeOverride whose
// theme set the inner padding to 0. The toolkit gives each override a scope of
// its own, numbered anew on every Refresh (fyne v2.8.5, internal/cache/theme.go
// OverrideTheme, container/theme.go). Fyne v2.8.2 keyed its cache of font faces
// by that scope, so every text parsed its fonts again and kept them for the
// life of the program: drawing the page of parts once allocated 2.7 GB, the
// window grew with every report it showed, and the render tool ran out of
// memory (2026-11-12). Fyne v2.8.5 keys the faces by the scope as well
// (internal/painter/font.go, CachedFontFace), frees the faces of a scope an
// override has left behind (container/theme.go rescope, ReleaseFontScope), and
// parses each font once for every scope (loadMeasureFont, parsedFonts) - but
// every new scope still builds faces of its own, and a text is still measured
// again in every scope (canvas/text.go MinSize, internal/cache/text.go
// GetFontMetrics). A
// RichText keeps the inner padding on all four sides, in its
// minimum size and in its layout alike (widget/richtext.go), so laying it out
// that much larger and that much up and to the left draws the same pixels with
// one cache entry for the whole window.
func tight(o fyne.CanvasObject) fyne.CanvasObject {
	return laidOut(tightLayout{}, o)
}

// tightLayout lays out its one text with the toolkit's inner padding outside
// its own bounds.
type tightLayout struct{}

// room is the inner padding the toolkit keeps round o, in the theme o is
// drawn with.
func room(o fyne.CanvasObject) float32 {
	return theme.CurrentForWidget(o).Size(theme.SizeNameInnerPadding)
}

func (tightLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	m, p := objects[0].MinSize(), 2*room(objects[0])
	return fyne.NewSize(max(0, m.Width-p), max(0, m.Height-p))
}

func (tightLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	p := room(objects[0])
	objects[0].Move(fyne.NewPos(-p, -p))
	objects[0].Resize(fyne.NewSize(size.Width+2*p, size.Height+2*p))
}
