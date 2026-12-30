package parts

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// RailItem is how one layer in the list down the side of the report is
// drawn: its mark, its name, its status in words, and the first line of
// what it found. chosen is the layer the page beside the list shows.
func RailItem(l document.Layer, chosen bool, state State) fyne.CanvasObject {
	tone := ToneOf(l.Status)
	sentence := l.Detail
	if sentence == "" {
		sentence = l.Reason
	}
	name := RowGrow(look.GapInline, 1,
		Text(CaptionMuted, l.ID),
		Clip(Strong, l.Name),
		Inked(CaptionStrong, look.ToneRole(tone), string(l.Status)),
	)
	text := Stack(look.GapTight, name, Clip(CaptionMuted, sentence))
	return railRow(chosen, state, RowGrow(look.GapRow, 1,
		Middle(Mark(tone, look.MarkRow)),
		Middle(text),
	))
}

// ToolItem is how one tool in the list down the side of Tools is drawn: its
// name and the first line of what it does, in the row a layer is drawn in.
func ToolItem(title, summary string, chosen bool, state State) fyne.CanvasObject {
	return railRow(chosen, state, Stack(look.GapTight, Clip(Strong, title), Clip(CaptionMuted, summary)))
}

// railRow is one row of a list down the side of a screen - a layer, a tool -
// drawn the same whatever it holds: the face that says chosen, hovered or
// focused, the bar that marks the chosen one, and the content (GUI rule 5:
// one drawing for every list, so they cannot come to look different).
func railRow(chosen bool, state State, content fyne.CanvasObject) fyne.CanvasObject {
	fill := color.Color(color.Transparent)
	switch {
	case chosen:
		fill = look.Colour(look.Raised)
	case state == Hover || state == Press:
		fill = look.Colour(look.Hovered)
	}
	face := canvas.NewRectangle(fill)
	face.CornerRadius = look.RadiusControl
	if state == Focused {
		face.StrokeColor = look.Colour(look.Focus)
		face.StrokeWidth = look.StrokeFocus
	}
	bar := canvas.NewRectangle(color.Transparent)
	if chosen {
		bar.FillColor = look.Colour(look.Chosen)
	}
	bar.CornerRadius = look.StrokeSelected / 2
	bar.SetMinSize(fyne.NewSize(look.StrokeSelected, 0))
	return Height(look.RailItemHeight, Layers(face,
		RowGrow(0, 1, Tall(Inset(0, look.InsetCell, 0, look.InsetCell, bar)),
			Middle(PadXY(look.InsetCell, 0, content))),
	))
}

// RailEntry is one layer of the rail as a part to press: open while it is
// the chosen one.
func RailEntry(l document.Layer, chosen bool) *Pressable {
	return NewPressable(func(s State, open bool) (fyne.CanvasObject, fyne.CanvasObject) {
		return nil, RailItem(l, open, s)
	}, nil, chosen)
}

// ChangedEntry is the entry of the rail that opens the page of what changed
// since the run before, drawn as a tool is: a name and a line, and no status,
// because a change is not one.
func ChangedEntry(line string, chosen bool) *Pressable {
	return NewPressable(func(s State, open bool) (fyne.CanvasObject, fyne.CanvasObject) {
		return nil, ToolItem(words.T(words.ChangesTitle), line, open, s)
	}, nil, chosen)
}

// Rail is the list of layers, in the report's causal order: L0 first, never
// sorted by how bad a status is (docs/18 section 4 rule 1). One layer is the
// chosen one, and pressing another - with the pointer, or with Space or
// Enter once Tab has reached it - chooses that one instead.
//
// What changed since the run before stands above the layers when something
// did. It is chosen like one of them, at the number after the last layer's, so
// a layer's number is its place in the report whether or not that entry is
// there.
type Rail struct {
	widget.BaseWidget
	// OnChosen is told the layer chosen, each time it is another one.
	OnChosen func(layer int)

	entries []*Pressable
	chosen  int
	list    fyne.CanvasObject
}

// NewRail is the rail of layers with the one at chosen chosen. changed is the
// line under the entry of what changed since the run before, or nothing for
// no such entry.
func NewRail(title string, layers []document.Layer, changed string, chosen int) *Rail {
	r := &Rail{chosen: chosen}
	add := func(entry *Pressable) *Pressable {
		i := len(r.entries)
		entry.OnTapped = func() { r.Choose(i) }
		r.entries = append(r.entries, entry)
		return entry
	}
	items := []fyne.CanvasObject{Inset(look.InsetCell, 0, 0, look.GapInline, Text(CaptionStrong, title))}
	for i, l := range layers {
		items = append(items, add(RailEntry(l, i == chosen)))
	}
	if changed != "" {
		entry := add(ChangedEntry(changed, len(layers) == chosen))
		items = append([]fyne.CanvasObject{Inset(0, 0, 0, look.GapRow, entry)}, items...)
	}
	r.list = Stack(look.GapTight, items...)
	r.ExtendBaseWidget(r)
	return r
}

// Choose makes the layer at i the chosen one. Choosing the one already
// chosen, or one the report does not have, changes nothing.
func (r *Rail) Choose(i int) {
	if i == r.chosen || i < 0 || i >= len(r.entries) {
		return
	}
	if r.chosen >= 0 && r.chosen < len(r.entries) {
		r.entries[r.chosen].SetOpen(false)
	}
	r.chosen = i
	r.entries[i].SetOpen(true)
	if r.OnChosen != nil {
		r.OnChosen(i)
	}
}

// Chosen is the layer chosen now.
func (r *Rail) Chosen() int { return r.chosen }

func (r *Rail) CreateRenderer() fyne.WidgetRenderer { return widget.NewSimpleRenderer(r.list) }
