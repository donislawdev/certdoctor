//go:build cgo

package main

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
)

// theTestsScreen is the screen of the machine the defect was measured on, with
// a task bar along the bottom.
var theTestsScreen = screen{width: 1533, height: 975, bottom: 48}

// TestAWindowHasRoomInTheMiddleOfTheScreen - the whole of it: a window as large
// as the room it has, put in the middle, has its title bar on the screen and
// nothing under what the system keeps an edge for.
func TestAWindowHasRoomInTheMiddleOfTheScreen(t *testing.T) {
	// A width divided by the scale and multiplied back is not always the same
	// number to the last bit, and which way it is off depends on the processor:
	// an ARM one rounds once where another rounds twice. No screen shows a
	// hundredth of a unit.
	const hair = 0.01
	for name, c := range map[string]struct {
		on    screen
		scale float32
	}{
		"a task bar at the bottom":           {theTestsScreen, 1},
		"the same, everything larger":        {theTestsScreen, 1.5},
		"a menu bar at the top and a dock":   {screen{width: 1512, height: 982, top: 38, bottom: 90}, 1},
		"a task bar on the left":             {screen{width: 1920, height: 1080, left: 62}, 1.25},
		"nothing kept, and a small screen":   {screen{width: 1366, height: 768}, 1},
		"a panel wider at the top than ours": {screen{width: 1920, height: 1080, top: 200, bottom: 10}, 2},
	} {
		most := c.on.room(c.scale)
		width, height := most.Width*c.scale, most.Height*c.scale
		left, top := (c.on.width-width)/2, (c.on.height-height)/2
		if left+hair < max(c.on.left, c.on.right) {
			t.Errorf("%s: a window %.0f wide starts %.0f in, and the edges take %.0f and %.0f", name, width, left, c.on.left, c.on.right)
		}
		if bar := top - look.TitleBarRoom*c.scale; bar+hair < c.on.top || top+hair < c.on.bottom {
			t.Errorf("%s: a window %.0f high has its title bar at %.0f and ends %.0f above the bottom, and the edges take %.0f and %.0f",
				name, height, bar, top, c.on.top, c.on.bottom)
		}
		if left > c.on.left+c.on.right && top > c.on.top+c.on.bottom+look.TitleBarRoom*c.scale {
			t.Errorf("%s: %.0f by %.0f leaves room on every side", name, width, height)
		}
	}
}

// TestAWindowIsNoLargerThanItsScreen - one closed while it was maximised, one
// from a larger screen, and one that fits, which is left as it is.
func TestAWindowIsNoLargerThanItsScreen(t *testing.T) {
	test.NewTempApp(t)
	known := func(s screen) func() (screen, bool) { return func() (screen, bool) { return s, true } }
	small := screen{width: 800, height: 600, bottom: 40}
	most := theTestsScreen.room(1)
	for name, c := range map[string]struct {
		on         func() (screen, bool)
		size, want fyne.Size
	}{
		"closed maximised":             {known(theTestsScreen), fyne.NewSize(1533, 904), fyne.NewSize(1533, most.Height)},
		"from a larger screen":         {known(theTestsScreen), fyne.NewSize(2400, 1300), most},
		"it fits":                      {known(theTestsScreen), fyne.NewSize(1240, 820), fyne.NewSize(1240, 820)},
		"never less than the smallest": {known(small), fyne.NewSize(1240, 820), fyne.NewSize(look.WindowMinWidth, look.WindowMinHeight)},
		"a screen nobody knows":        {func() (screen, bool) { return screen{}, false }, fyne.NewSize(2400, 1300), fyne.NewSize(2400, 1300)},
		"no screen to ask about":       {nil, fyne.NewSize(2400, 1300), fyne.NewSize(2400, 1300)},
	} {
		w := test.NewTempWindow(t, widget.NewLabel("x"))
		w.SetPadded(false)
		w.Resize(c.size)
		setup{screen: c.on}.keepOnScreen(w)
		if got := w.Canvas().Size(); got != c.want {
			t.Errorf("%s: a window of %v becomes %v, want %v", name, c.size, got, c.want)
		}
	}
}

// TestAScreenThatCannotBeReadIsUnknown - the library was never started in this
// test, so its answer is a panic, which must not reach a window that opened.
func TestAScreenThatCannotBeReadIsUnknown(t *testing.T) {
	if s, known := mainScreen(); known {
		t.Errorf("with the library never started, the screen is said to be %+v", s)
	}
}
