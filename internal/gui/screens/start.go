package screens

import (
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// StartForm is what the start screen hands to whoever runs the window: the
// address field, the one primary action, the fold holding the options, and
// the form read as a request.
type StartForm struct {
	Address  *widget.Entry
	Diagnose *parts.Button
	// Recent opens the list of the addresses kept, inside the address field -
	// nil when there are none (Opening.Recent).
	Recent  *parts.Button
	Options *parts.Pressable
	Links   []Link
	Tabs    *parts.Tabs
	optionControls
}

// Request reads the form as it stands now.
func (f *StartForm) Request() request.Request {
	r := f.read()
	r.Address = f.Address.Text
	return r
}

// SetOptions sets the options of the form to what r holds, and leaves the
// address.
func (f *StartForm) SetOptions(r request.Request) { f.fill(r) }

// Opening is what the start screen opens with.
type Opening struct {
	// Form is what the fields hold.
	Form request.Request
	// Options says the options stand open.
	Options bool
	// Recent says there are addresses kept to offer.
	Recent bool
	// Software says the window is drawn by the software renderer shipped
	// beside it rather than by the graphics driver (ADR125 point 2). Said here,
	// on the screen a person sees first after a double click, because the
	// standard error that says it too is one they do not see - and only when
	// it is so.
	Software bool
	// Unread says something is wrong with the saved settings, which the
	// Settings screen explains and a person who does not open it would not
	// learn.
	Unread bool
}

// Start is the first screen: what to diagnose, and the switches of the
// command line the window offers, one field each, in the order and with the
// words the window's list of them gives (ADR121 point 3). Diagnose is the one
// primary action.
func Start(icon fyne.Resource, version string, opening Opening) (fyne.CanvasObject, *StartForm) {
	form := &StartForm{
		Address:        widget.NewEntry(),
		Diagnose:       parts.NewButton(parts.Primary, words.T(words.Diagnose), theme.SearchIcon(), nil),
		optionControls: newOptionControls(),
	}
	// Before anything else is done with the field: the toolkit draws the button
	// in it only when it is there the first time the field is measured.
	if opening.Recent {
		form.Recent = parts.NewButton(parts.Quiet, words.T(words.TargetRecent), theme.MenuDropDownIcon(), nil)
		form.Address.ActionItem = form.Recent
	}
	form.Address.SetPlaceHolder(words.T(words.TargetExample))
	form.Address.SetText(opening.Form.Address)

	var fields []fyne.CanvasObject
	for _, o := range request.Offered {
		fields = append(fields, parts.Field(words.T(o.Label), form.control(o), words.T(o.Hint)))
	}
	target := parts.Card(words.T(words.TargetCardNew), nil,
		parts.Stack(look.GapTight,
			parts.RowGrow(look.GapButtons, 0, form.Address, form.Diagnose),
			parts.Para(parts.CaptionMuted, words.T(words.TargetHint)),
		),
	)
	form.Options = parts.Fold(words.T(words.OptionsCard), OptionsLine(form.read), opening.Options,
		parts.Para(parts.CaptionMuted, words.T(words.OptionsNote)),
		parts.Form(fields...),
	)
	form.fill(opening.Form)
	form.changed(form.Options.Refresh)
	intro := parts.Stack(look.GapRow,
		parts.Text(parts.Title, words.T(words.StartTitle)),
		parts.Para(parts.BodyMuted, words.T(words.StartLead)),
	)
	sections := []fyne.CanvasObject{intro, target, form.Options, parts.Para(parts.CaptionMuted, words.T(words.StartPromise))}
	if opening.Software {
		sections = append(sections, parts.Para(parts.CaptionMuted, words.T(words.SoftwareDrawing)))
	}
	if opening.Unread {
		sections = append(sections, parts.Para(parts.CaptionMuted, words.T(words.SettingsSeeThere)))
	}
	c := columnOf(icon, version, PlaceDiagnose, sections...)
	form.Links, form.Tabs = c.links, c.tabs
	return c.page, form
}

// OptionsLine is what the fold of the options says when it is closed: which
// of them are set in what now answers, or what a run does with none set. now
// may be nil, for a form with none.
func OptionsLine(now func() request.Request) func() string {
	return func() string {
		var set []string
		if now != nil {
			for _, o := range now().Set() {
				set = append(set, words.T(o.Label))
			}
		}
		if len(set) == 0 {
			return words.T(words.OptionsClosed)
		}
		return fmt.Sprintf(words.T(words.OptionsSet), strings.Join(set, ", "))
	}
}

// optionControls are the controls of the options the window offers, by
// switch: on the start screen for one run, and on Settings for what the start
// screen begins with. One making of them, so an option looks and reads the
// same in both.
type optionControls struct {
	Typed  map[string]*widget.Entry
	Ticked map[string]*widget.Check
}

func newOptionControls() optionControls {
	return optionControls{Typed: map[string]*widget.Entry{}, Ticked: map[string]*widget.Check{}}
}

// control is the field one option is set with, kept by its switch so it can
// be read back. A number of seconds is a short field with its unit beside it,
// showing the number an empty field means.
func (c optionControls) control(o request.Option) fyne.CanvasObject {
	switch o.Control() {
	case request.Tick:
		tick := widget.NewCheck("", nil)
		c.Ticked[o.Switch] = tick
		return parts.Height(look.ControlHeight, parts.Own(tick))
	case request.Seconds:
		seconds := widget.NewEntry()
		seconds.SetPlaceHolder(strconv.Itoa(o.Default))
		c.Typed[o.Switch] = seconds
		return parts.Row(look.GapInline,
			parts.Width(look.FieldWidthShort, seconds),
			parts.Middle(parts.Text(parts.BodyMuted, words.T(words.OptTimeoutUnit))))
	default:
		line := widget.NewEntry()
		line.SetPlaceHolder(words.T(o.Example))
		c.Typed[o.Switch] = line
		return line
	}
}

// read is the options as they stand now.
func (c optionControls) read() request.Request {
	r := request.Request{Typed: map[string]string{}, Ticked: map[string]bool{}}
	for name, e := range c.Typed {
		r.Typed[name] = e.Text
	}
	for name, t := range c.Ticked {
		r.Ticked[name] = t.Checked
	}
	return r
}

// fill sets the options to what r holds, and those it does not hold to
// nothing.
func (c optionControls) fill(r request.Request) {
	for name, e := range c.Typed {
		e.SetText(r.Typed[name])
	}
	for name, t := range c.Ticked {
		t.SetChecked(r.Ticked[name])
	}
}

// changed calls tell after every change of an option.
func (c optionControls) changed(tell func()) {
	for _, e := range c.Typed {
		e.OnChanged = func(string) { tell() }
	}
	for _, t := range c.Ticked {
		t.OnChanged = func(bool) { tell() }
	}
}
