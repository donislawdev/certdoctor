// Package screens puts parts together into the window's screens. A screen
// sets no colour, distance, size or word of its own.
package screens

import (
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/model"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// head is the bar across the top of every screen, with the buttons that
// lead out of the window at its far end, and those buttons for whoever runs
// the window to say what pressing them does. On every screen rather than
// some: a button that is there on one screen and gone on the next is one
// people conclude they imagined. Quiet, so neither competes with the
// screen's one primary action.
//
// THE TABS BETWEEN THE WINDOW'S PLACES ARE ON IT TOO, with place the one this
// screen belongs to: every screen of a diagnosis is Diagnose, the tools are
// Tools (D23). On every screen for the reason the links are.
func head(icon fyne.Resource, version string, place int) (fyne.CanvasObject, []Link, *parts.Tabs) {
	l := newLinks()
	tabs := parts.NewTabs([]string{words.T(words.NavDiagnose), words.T(words.NavTools)}, place)
	return parts.Header(icon, words.T(words.AppName), version, tabs, buttonsOf(l)...), l, tabs
}

// The places of the window, as the tabs on its bar number them.
const (
	PlaceDiagnose = iota
	PlaceTools
)

// Link is a button that leaves the window for a page in the browser, and the
// address of that page. What a press does is the window's to say.
type Link struct {
	*parts.Button
	Address string
}

// links are the pages the window leads to: the project on GitHub - the code,
// the releases and the place to report a problem - and Donate, with the
// heart. One list, so a third is one line here (GUI rules 5 and 8). GitHub
// has no picture: the toolkit ships no mark for the site, and the site's own
// mark is somebody else's trademark.
var links = []struct {
	name    words.Key
	picture fyne.Resource
	address string
}{
	{words.LinkGitHub, nil, words.RepositoryURL},
	{words.LinkDonate, parts.Heart(), words.SupportURL},
}

// newLinks makes a button of each page, pressing nothing yet.
func newLinks() []Link {
	made := make([]Link, len(links))
	for i, l := range links {
		made[i] = Link{Button: parts.NewButton(parts.Quiet, words.T(l.name), l.picture, nil), Address: l.address}
	}
	return made
}

// Links is the buttons of the bar as the catalogue shows them.
func Links() []fyne.CanvasObject { return buttonsOf(newLinks()) }

// buttonsOf is the buttons of links, for a row to hold.
func buttonsOf(l []Link) []fyne.CanvasObject {
	buttons := make([]fyne.CanvasObject, len(l))
	for i := range l {
		buttons[i] = l[i].Button
	}
	return buttons
}

// StartForm is what the start screen hands to whoever runs the window: the
// address field, the one primary action, the fold holding the options, and
// the form read as a request.
type StartForm struct {
	Address  *widget.Entry
	Diagnose *parts.Button
	Options  *parts.Pressable
	Links    []Link
	Tabs     *parts.Tabs
	typed    map[string]*widget.Entry
	ticked   map[string]*widget.Check
}

// Request reads the form as it stands now.
func (f *StartForm) Request() request.Request {
	r := request.Request{Address: f.Address.Text, Typed: map[string]string{}, Ticked: map[string]bool{}}
	for name, e := range f.typed {
		r.Typed[name] = e.Text
	}
	for name, c := range f.ticked {
		r.Ticked[name] = c.Checked
	}
	return r
}

// Start is the first screen: what to diagnose, and the switches of the
// command line the window offers, one field each, in the order and with the
// words the window's list of them gives (ADR121 point 3). Diagnose is the one
// primary action.
//
// software says the window is drawn by the software renderer shipped beside
// it rather than by the graphics driver (ADR125 point 2). Said here, on the
// screen a person sees first after a double click, because the standard error
// that says it too is one they do not see - and only when it is so.
func Start(icon fyne.Resource, version string, optionsOpen, software bool) (fyne.CanvasObject, *StartForm) {
	form := &StartForm{
		Address:  widget.NewEntry(),
		Diagnose: parts.NewButton(parts.Primary, words.T(words.Diagnose), theme.SearchIcon(), nil),
		typed:    map[string]*widget.Entry{},
		ticked:   map[string]*widget.Check{},
	}
	form.Address.SetPlaceHolder(words.T(words.TargetExample))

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
	form.Options = parts.Fold(words.T(words.OptionsCard), words.T(words.OptionsClosed), optionsOpen,
		parts.Para(parts.CaptionMuted, words.T(words.OptionsNote)),
		parts.Form(fields...),
	)
	intro := parts.Stack(look.GapRow,
		parts.Text(parts.Title, words.T(words.StartTitle)),
		parts.Para(parts.BodyMuted, words.T(words.StartLead)),
	)
	sections := []fyne.CanvasObject{intro, target, form.Options, parts.Para(parts.CaptionMuted, words.T(words.StartPromise))}
	if software {
		sections = append(sections, parts.Para(parts.CaptionMuted, words.T(words.SoftwareDrawing)))
	}
	body := parts.Column(look.ColumnWidth, parts.Inset(0, look.InsetPage, 0, look.InsetPage,
		parts.Stack(look.GapCard, sections...)))
	bar, links, tabs := head(icon, version, PlaceDiagnose)
	form.Links, form.Tabs = links, tabs
	page := container.NewBorder(bar, nil, nil, nil,
		parts.VScroll(parts.PadXY(look.InsetPage, 0, body)))
	return page, form
}

// control is the field one option is set with, kept by its switch so the form
// can be read back. A number of seconds is a short field with its unit beside
// it, showing the number an empty field means.
func (f *StartForm) control(o request.Option) fyne.CanvasObject {
	switch o.Control() {
	case request.Tick:
		tick := widget.NewCheck("", nil)
		f.ticked[o.Switch] = tick
		return parts.Height(look.ControlHeight, parts.Own(tick))
	case request.Seconds:
		seconds := widget.NewEntry()
		seconds.SetPlaceHolder(strconv.Itoa(o.Default))
		f.typed[o.Switch] = seconds
		return parts.Row(look.GapInline,
			parts.Width(look.FieldWidthShort, seconds),
			parts.Middle(parts.Text(parts.BodyMuted, words.T(words.OptTimeoutUnit))))
	default:
		line := widget.NewEntry()
		line.SetPlaceHolder(words.T(o.Example))
		f.typed[o.Switch] = line
		return line
	}
}

// ReportView is the report screen as whoever runs the window wires it: back
// to the form, save what this run made, run it again - and the layer shown.
type ReportView struct {
	New, Save, Again *parts.Button
	// SaveAuthority is Save the authority's certificate, above the trust
	// matrix - nil when the report is not offered it (Authority).
	SaveAuthority *parts.Button
	Links         []Link
	Tabs          *parts.Tabs

	rail   *parts.Rail
	shown  *fyne.Container
	report model.Report
	// pages is each layer's page in its own scroll, made the first time the
	// layer is chosen and kept, so a command opened in one layer is still
	// open, and the page still where it was scrolled to, on coming back.
	pages map[int]*parts.Scroll
	// above is what stands above the list of trust stores about the
	// authority's certificate, on the page of the first layer with stores -
	// the one layer that has them - or nil for nothing.
	above fyne.CanvasObject
}

// Authority is what the report screen says about the authority's certificate
// above its trust matrix (ADR166 point 4): the offer, with its button, or
// where a run saved it - or nothing when both are empty.
type Authority struct {
	Offered bool
	Saved   string
}

// Chosen is the layer the screen shows.
func (v *ReportView) Chosen() int { return v.rail.Chosen() }

// show puts the page of layer i beside the rail.
func (v *ReportView) show(i int) {
	page, ok := v.pages[i]
	if !ok {
		page = v.page(i, -1)
		v.pages[i] = page
	}
	v.shown.Objects = []fyne.CanvasObject{page}
	v.shown.Refresh()
}

// page is layer i's page, with what stands above the list of trust stores when that
// layer has it.
func (v *ReportView) page(i, open int) *parts.Scroll {
	var above fyne.CanvasObject
	if i == trustAt(v.report.Layers) {
		above = v.above
	}
	return layerPage(v.report.Layers[i], open, above)
}

// trustAt is the first layer with a trust matrix, or -1.
func trustAt(layers []model.Layer) int {
	for i, l := range layers {
		if len(l.Stores) > 0 {
			return i
		}
	}
	return -1
}

// layerPage is a layer's page as the screen scrolls it. The room below the
// last card and right of the cards is inside the scroll, so the page ends
// clear of the window's edge and the scroll bar stands in that room rather
// than over a card.
func layerPage(l model.Layer, open int, above fyne.CanvasObject) *parts.Scroll {
	return parts.VScroll(parts.Inset(0, 0, look.InsetPage, look.InsetPage, layerDetail(l, open, above)))
}

// AuthorityNote is what stands above the list of trust stores about the authority's
// certificate: the file a run saved, with Copy, or the offer with its
// sentence and its button - which it also answers - or nil for nothing.
func AuthorityNote(a Authority) (fyne.CanvasObject, *parts.Button) {
	switch {
	case a.Saved != "":
		return parts.Stack(look.GapRow,
			parts.Message(theme.ConfirmIcon(), words.T(words.AuthoritySaved), words.T(words.AuthoritySavedWhat)),
			parts.Command(a.Saved, false, "", "", nil)), nil
	case a.Offered:
		button := parts.NewButton(parts.Secondary, words.T(words.AuthorityButton), theme.DocumentSaveIcon(), nil)
		return parts.Stack(look.GapRow,
			parts.Message(theme.InfoIcon(), "", words.T(words.AuthorityOffer)),
			parts.Row(0, button)), button
	}
	return nil, nil
}

// Report is the screen after a run: what was diagnosed and the actions on
// it, the verdict, then the layers down the side in the report's order and
// the chosen layer beside them. selected is the layer it opens on, and open
// the store of that layer whose command it opens on, -1 for none. authority
// is what its trust matrix says about the authority's certificate.
//
// ONLY THE LAYERS SCROLL - OBS218 (b). The title with its actions and the
// verdict stand still at the top, and below them the list of layers and the
// chosen layer's page each scroll on their own. A screen that scrolls as one
// takes the verdict, Save report and the list of layers off the screen as
// soon as somebody reads down the trust matrix - seen on the window on
// 2026-11-10.
func Report(icon fyne.Resource, r model.Report, selected, open int, authority Authority) (fyne.CanvasObject, *ReportView) {
	v := &ReportView{
		New:    parts.NewButton(parts.Quiet, words.T(words.NewTarget), theme.NavigateBackIcon(), nil),
		Save:   parts.NewButton(parts.Secondary, words.T(words.SaveReport), theme.DocumentSaveIcon(), nil),
		Again:  parts.NewButton(parts.Primary, words.T(words.RunAgain), theme.ViewRefreshIcon(), nil),
		rail:   parts.NewRail(words.T(words.LayersHead), r.Layers, selected),
		report: r,
	}
	v.above, v.SaveAuthority = AuthorityNote(authority)
	v.pages = map[int]*parts.Scroll{selected: v.page(selected, open)}
	v.shown = parts.Layers(v.pages[selected])
	v.rail.OnChosen = v.show
	actions := parts.Row(look.GapButtons, v.New, v.Save, v.Again)
	title := parts.RowGrow(look.GapCard, 0,
		parts.Middle(parts.Stack(look.GapTight,
			parts.Text(parts.CaptionStrong, words.T(words.ReportFor)),
			parts.Clip(parts.Title, r.Target),
		)),
		parts.Middle(actions),
	)
	top := parts.Column(look.PageWidth, parts.Inset(look.InsetPage, look.InsetPage, look.InsetPage, look.GapCard,
		parts.Stack(look.GapCard, title, parts.Verdict(r))))
	rail := parts.VScroll(parts.Inset(0, 0, 0, look.InsetPage, v.rail))
	lower := parts.ColumnFill(look.PageWidth, parts.Inset(look.InsetPage, 0, 0, 0,
		parts.RowTop(look.GapCard, 1, parts.Tall(parts.Width(look.RailWidth, rail)), parts.Tall(v.shown))))
	bar, links, tabs := head(icon, r.Version, PlaceDiagnose)
	v.Links, v.Tabs = links, tabs
	return container.NewBorder(bar, nil, nil, nil, container.NewBorder(top, nil, nil, nil, lower)), v
}

// layerDetail is a layer's cards, with above at the top of its trust matrix
// when there is something to say there.
func layerDetail(l model.Layer, open int, above fyne.CanvasObject) fyne.CanvasObject {
	title := parts.Row(look.GapInline,
		parts.Middle(parts.Text(parts.Heading, l.Name)),
		parts.Middle(parts.Text(parts.BodyMuted, l.ID)),
		parts.Middle(parts.Badge(l.Status, look.Page)),
	)
	head := []fyne.CanvasObject{parts.Height(look.ControlHeight, parts.Middle(title))}
	if l.Reason != "" {
		head = append(head, parts.Text(parts.Strong, words.Reason(l.Reason)))
	}
	head = append(head, parts.Para(parts.BodyMuted, l.Detail))
	cards := []fyne.CanvasObject{parts.Stack(look.GapTight, head...)}
	// One card a kind of finding, in the order the report lists them: the
	// kind is the card's name and how many there are, and the report's own
	// sentences are the rows, each with its evidence under it. The chain a
	// server presented follows the card of the handshake that carried it.
	for _, g := range groups(l.Findings) {
		cards = append(cards, findingCard(g))
		for _, f := range g.findings {
			if f.Handshake != nil {
				cards = append(cards, chainCards(f.Handshake.Chain)...)
			}
		}
	}
	if len(l.NotSet) > 0 {
		cards = append(cards, notSetCard(l.NotSet))
	}
	if len(l.Stores) > 0 {
		matrix := []fyne.CanvasObject{parts.Matrix(l.Stores, open)}
		if above != nil {
			matrix = append([]fyne.CanvasObject{above, parts.Rule()}, matrix...)
		}
		cards = append(cards, parts.Card(words.T(words.MatrixCard), countOf(len(l.Stores)), matrix...))
	}
	if len(cards) == 1 {
		cards = append(cards, parts.Empty(words.T(words.EmptyLayer)))
	}
	return parts.Stack(look.GapCard, cards...)
}

// findingCard is the card of one kind of finding: each sentence, and under
// it the evidence the report carries for it.
func findingCard(g group) fyne.CanvasObject {
	var rows []fyne.CanvasObject
	for i, f := range g.findings {
		if i > 0 {
			rows = append(rows, parts.Rule())
		}
		row := []fyne.CanvasObject{parts.Para(parts.Body, f.Summary)}
		if evidence := evidenceRows(f); len(evidence) > 0 {
			row = append(row, parts.Fields(evidence))
		}
		rows = append(rows, parts.Stack(look.GapTight, row...))
	}
	return parts.Card(words.Kind(g.kind), countOf(len(g.findings)), parts.Stack(look.GapRow, rows...))
}

// countOf is how many things a card holds, beside its name.
func countOf(n int) fyne.CanvasObject {
	return parts.Middle(parts.Text(parts.CaptionMuted, strconv.Itoa(n)))
}

type group struct {
	kind     string
	findings []model.Finding
}

func groups(findings []model.Finding) []group {
	var out []group
	at := map[string]int{}
	for _, f := range findings {
		i, ok := at[f.Kind]
		if !ok {
			i = len(out)
			at[f.Kind] = i
			out = append(out, group{kind: f.Kind})
		}
		out[i].findings = append(out[i].findings, f)
	}
	return out
}

// RunningView is what the running screen hands to whoever runs the window:
// Cancel, and the time used, set in place every second while the screen
// stands.
type RunningView struct {
	Cancel *parts.Button
	Links  []Link
	Tabs   *parts.Tabs
	clock
}

// Show sets the time used: the words, the share of the limit gone, and whether
// there is a limit to draw a share of (clock.show).
func (v *RunningView) Show(text string, share float32, bounded bool) { v.show(text, share, bounded) }

// Words are the time used as the screen says it now.
func (v *RunningView) Words() string { return v.time.Words() }

// Running is the screen while the command line works: what is being
// diagnosed, the time used out of the limit, and Cancel.
func Running(icon fyne.Resource, version, target string) (fyne.CanvasObject, *RunningView) {
	v := &RunningView{
		Cancel: parts.NewButton(parts.Secondary, words.T(words.Cancel), theme.CancelIcon(), nil),
		clock:  newClock(),
	}
	card := parts.Card("", nil,
		parts.Stack(look.GapTight,
			parts.Text(parts.CaptionStrong, words.T(words.RunningTitle)),
			parts.Clip(parts.Title, target),
		),
		parts.Para(parts.BodyMuted, words.T(words.RunningLayers)),
		v.track,
		parts.RowGrow(look.GapButtons, 0, parts.Middle(v.time), v.Cancel),
		parts.Para(parts.CaptionMuted, words.T(words.RunningNote)),
	)
	body := parts.Column(look.ColumnWidth, parts.Inset(0, look.InsetPage, 0, look.InsetPage, card))
	bar, links, tabs := head(icon, version, PlaceDiagnose)
	v.Links, v.Tabs = links, tabs
	return container.NewBorder(bar, nil, nil, nil,
		parts.VScroll(parts.PadXY(look.InsetPage, 0, body))), v
}

// TroubleView is what the trouble screen hands to whoever runs the window:
// Back, which leads to the form as it was, and the links on its bar.
type TroubleView struct {
	Back  *parts.Button
	Links []Link
	Tabs  *parts.Tabs
}

// Trouble is the screen when certdoctor itself could not run.
func Trouble(icon fyne.Resource, version, title, what, todo, printed string) (fyne.CanvasObject, *TroubleView) {
	v := &TroubleView{Back: parts.NewButton(parts.Primary, words.T(words.Back), theme.NavigateBackIcon(), nil)}
	card := parts.Problem(title, what, todo, printed, v.Back)
	body := parts.Column(look.ColumnWidth, parts.Inset(0, look.InsetPage, 0, look.InsetPage, card))
	bar, links, tabs := head(icon, version, PlaceDiagnose)
	v.Links, v.Tabs = links, tabs
	return container.NewBorder(bar, nil, nil, nil,
		parts.VScroll(parts.PadXY(look.InsetPage, 0, body))), v
}
