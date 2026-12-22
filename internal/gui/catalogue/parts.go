package catalogue

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/model"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TypeLadder is the page of type: every rung with what it is used for.
func TypeLadder(sample model.Report) fyne.CanvasObject {
	rungs := []struct {
		style parts.Style
		name  string
		text  string
	}{
		{parts.Title, "Title 22 bold", words.T(words.StartTitle)},
		{parts.Heading, "Heading 16 bold", "Trust matrix"},
		{parts.Lead, "Lead 16", sample.Verdict.Sentence},
		{parts.Body, "Body 14", sample.Layers[5].Detail},
		{parts.BodyMuted, "Body 14 muted", words.T(words.StartLead)},
		{parts.Strong, "Body 14 bold", "system-store"},
		{parts.Caption, "Caption 12", words.T(words.StartPromise)},
		{parts.CaptionMuted, "Caption 12 muted", words.T(words.TargetHint)},
		{parts.CaptionStrong, "Caption 12 bold muted", words.T(words.ColTrusts)},
		{parts.Mono, "Mono 13", `certutil -user -addstore Root "<certificate.pem>"`},
		{parts.MonoMuted, "Mono 13 muted", `C:\Program Files\OpenJDK\jdk-26.0.2.1`},
	}
	rows := make([]fyne.CanvasObject, 0, len(rungs))
	for _, r := range rungs {
		rows = append(rows, parts.RowTop(look.GapCard, 1,
			parts.Width(look.SheetColumn/2, parts.Text(parts.MonoMuted, r.name)),
			parts.Limit(look.ProseWidth, parts.Para(r.style, r.text)),
		))
	}
	return page(words.CatType, parts.Card("", nil, parts.Stack(look.GapCard, rows...)))
}

func labelled(name words.Key, o fyne.CanvasObject) fyne.CanvasObject {
	return parts.Stack(look.GapInline, o, parts.Text(parts.CaptionMuted, words.T(name)))
}

var states = []struct {
	state parts.State
	name  words.Key
}{
	{parts.Rest, words.CatRest},
	{parts.Hover, words.CatHover},
	{parts.Press, words.CatPress},
	{parts.Focused, words.CatFocus},
	{parts.Disabled, words.CatDisabled},
}

func buttons() fyne.CanvasObject {
	kinds := []struct {
		kind  parts.Kind
		name  words.Key
		label words.Key
		icon  fyne.Resource
	}{
		{parts.Primary, words.CatPrimary, words.Diagnose, theme.SearchIcon()},
		{parts.Secondary, words.CatSecondary, words.SaveReport, theme.DocumentSaveIcon()},
		{parts.Quiet, words.CatQuiet, words.NewTarget, theme.NavigateBackIcon()},
		{parts.Quiet, words.CatQuietHeart, words.LinkDonate, parts.Heart()},
	}
	var rows []fyne.CanvasObject
	for _, k := range kinds {
		var cells []fyne.CanvasObject
		for _, s := range states {
			cells = append(cells, labelled(s.name, parts.NewButton(k.kind, words.T(k.label), k.icon, nil).Pin(s.state)))
		}
		rows = append(rows, parts.Field(words.T(k.name), parts.Row(look.GapCard, cells...), ""))
	}
	return parts.Card(words.T(words.CatButtons), nil, parts.Form(rows...))
}

// Fields is the boxes to type in; the one to show with the keyboard in it
// is handed back so the caller can focus it on a real canvas.
func fields() (fyne.CanvasObject, fyne.Focusable) {
	empty := widget.NewEntry()
	empty.SetPlaceHolder(words.T(words.TargetExample))
	filled := widget.NewEntry()
	filled.SetText("https://untrusted-root.badssl.com")
	focused := widget.NewEntry()
	focused.SetText("https://example.com")
	off := widget.NewEntry()
	off.SetText("https://example.com")
	off.Disable()
	box := func(e fyne.CanvasObject) fyne.CanvasObject { return parts.Width(look.ColumnWidth/3, e) }
	checkOff := widget.NewCheck(words.T(words.OptRedact), nil)
	checkOn := widget.NewCheck(words.T(words.OptRedact), nil)
	checkOn.SetChecked(true)
	checkDisabled := widget.NewCheck(words.T(words.OptRedact), nil)
	checkDisabled.Disable()
	return parts.Card(words.T(words.CatFields), nil,
		parts.Row(look.GapCard,
			labelled(words.CatEmpty, box(empty)),
			labelled(words.CatFilled, box(filled)),
			labelled(words.CatFocus, box(focused)),
			labelled(words.CatDisabled, box(off)),
		),
		parts.Row(look.GapCard,
			labelled(words.CatRest, checkOff),
			labelled(words.CatChecked, checkOn),
			labelled(words.CatDisabled, checkDisabled),
		),
	), focused
}

func commands(r model.Report) fyne.CanvasObject {
	stores := r.Layers[5].Stores
	var user, machine model.Store
	for _, s := range stores {
		if s.Instance == "CurrentUser" {
			user = s
		}
		if s.Instance == "LocalMachine" {
			machine = s
		}
	}
	long := `keytool -importcert -noprompt -trustcacerts -alias certdoctor-authority -file "<certificate.pem>" -keystore "C:\Program Files\OpenJDK\jdk-26.0.2.1\lib\security\cacerts" -storepass changeit`
	return parts.Card(words.T(words.CatCommands), nil,
		labelled(words.CatRest, parts.Command(user.Command, user.NeedsAdmin, user.Elevation, user.Caveat, nil)),
		labelled(words.CatCopied, parts.Command(machine.Command, machine.NeedsAdmin, machine.Elevation, machine.Caveat,
			parts.CopyButton(machine.Command, true))),
		labelled(words.CatSampleLong, parts.Command(long, true, machine.Elevation, "", nil)),
	)
}

func matrix(r model.Report) fyne.CanvasObject {
	stores := r.Layers[5].Stores
	pick := func(t model.Trust) model.Store {
		for _, s := range stores {
			if s.Trust == t {
				return s
			}
		}
		return model.Store{Runtime: "pip", Instance: "-", Trust: t}
	}
	yes, no := pick(model.TrustYes), pick(model.TrustNo)
	not := model.Store{Runtime: "java", Instance: `C:\Program Files\Java\jre1.8.0_503`, Trust: model.TrustNotAssessed, ChosenBy: []string{"JAVA_HOME"}}
	long := yes
	long.Instance = `C:\Users\jdoe\AppData\Local\Programs\A deliberately long folder name\that keeps going\python.exe`
	long.ChosenBy = []string{"REQUESTS_CA_BUNDLE", "PATH", "py launcher"}
	// A store with a command to open in every state the pointer and the
	// keyboard put it in, open, and one with nothing to open, which takes
	// neither.
	rows := []fyne.CanvasObject{parts.MatrixHead(), parts.Rule()}
	for _, s := range []struct {
		store model.Store
		open  bool
		state parts.State
		name  words.Key
	}{
		{no, false, parts.Rest, words.CatRest},
		{no, false, parts.Hover, words.CatHover},
		{no, false, parts.Focused, words.CatFocus},
		{no, true, parts.Rest, words.CatOpen},
		{long, false, parts.Rest, words.CatLongLabel},
		{not, false, parts.Rest, words.CatNothing},
	} {
		row := parts.StoreRow(s.store, s.open)
		if s.store.Command != "" {
			row.Pin(s.state)
		}
		rows = append(rows, labelledRow(s.name, row))
	}
	return parts.Card(words.T(words.CatMatrix), nil, parts.Stack(look.GapTight, rows...))
}

func labelledRow(name words.Key, o fyne.CanvasObject) fyne.CanvasObject {
	return parts.Stack(look.GapTight, o, parts.Inset(look.InsetCell, 0, 0, 0, parts.Text(parts.CaptionMuted, words.T(name))))
}

func rail(r model.Report) fyne.CanvasObject {
	l := r.Layers
	long := l[2]
	long.Name = words.T(words.CatSampleLong)
	items := []struct {
		layer  model.Layer
		chosen bool
		state  parts.State
		name   words.Key
	}{
		{l[5], true, parts.Rest, words.CatSelected},
		{l[0], false, parts.Rest, words.CatRest},
		{l[2], false, parts.Hover, words.CatHover},
		{l[4], false, parts.Focused, words.CatFocus},
		{l[5], true, parts.Focused, words.CatSelFocus},
		{long, false, parts.Rest, words.CatLongLabel},
	}
	var cells []fyne.CanvasObject
	for _, it := range items {
		cells = append(cells, parts.Width(look.RailWidth, labelled(it.name, parts.RailEntry(it.layer, it.chosen).Pin(it.state))))
	}
	return parts.Card(words.T(words.CatRail), nil, parts.Row(look.GapCard, cells[:3]...), parts.Row(look.GapCard, cells[3:]...))
}

func marks() fyne.CanvasObject {
	tones := []look.Tone{look.TonePass, look.ToneWarn, look.ToneFail, look.ToneUnknown}
	var cells []fyne.CanvasObject
	for _, size := range []float32{look.MarkInline, look.MarkRow, look.MarkLarge} {
		for _, t := range tones {
			cells = append(cells, parts.Middle(parts.Mark(t, size)))
		}
		cells = append(cells, parts.Gap(look.GapCard))
	}
	return parts.Card(words.T(words.CatMarks), nil, parts.Row(look.GapField, cells...))
}

func badges() fyne.CanvasObject {
	var row1, row2 []fyne.CanvasObject
	for _, s := range []model.Status{model.Pass, model.Warn, model.Fail, model.Unknown} {
		row1 = append(row1, parts.Badge(s, look.Surface))
	}
	for _, t := range []model.Trust{model.TrustYes, model.TrustNo, model.TrustNotAssessed, model.TrustUnchecked} {
		tone, word := parts.TrustTone(t)
		row2 = append(row2, parts.Pill(tone, words.T(word), look.Surface))
	}
	// The chip has a row of its own: beside the four answers the page grew wider
	// than the smallest window.
	admin := parts.Chip(nil, words.T(words.NeedsAdmin), look.Surface)
	return parts.Card(words.T(words.CatBadges), nil, parts.Row(look.GapField, row1...), parts.Row(look.GapField, row2...),
		parts.Row(look.GapField, admin))
}

// header is the bar across the top as every screen has it, and with a
// version string as long as a build of the release candidates writes.
func header(icon fyne.Resource, r model.Report) fyne.CanvasObject {
	name := words.T(words.AppName)
	places := []string{words.T(words.NavDiagnose), words.T(words.NavTools)}
	return parts.Card(words.T(words.CatHeader), nil,
		parts.Header(icon, name, r.Version, parts.NewTabs(places, screens.PlaceDiagnose), screens.Links()...),
		parts.Header(icon, name, "0.1.0-rc.12+20261103.2a8b152dirty", parts.NewTabs(places, screens.PlaceTools),
			screens.Links()...),
	)
}

// tabs are the places of the window in every state a tab takes.
func tabs() fyne.CanvasObject {
	items := []struct {
		chosen bool
		state  parts.State
		name   words.Key
	}{
		{true, parts.Rest, words.CatSelected},
		{false, parts.Rest, words.CatRest},
		{false, parts.Hover, words.CatHover},
		{false, parts.Focused, words.CatFocus},
		{true, parts.Focused, words.CatSelFocus},
	}
	var cells []fyne.CanvasObject
	for _, it := range items {
		cells = append(cells, labelled(it.name, parts.TabItem(words.T(words.NavTools), it.chosen, it.state)))
	}
	return parts.Card(words.T(words.CatTabs), nil, parts.Row(look.GapCard, cells...))
}

// toolList is a tool in the list in every state, with a name and a summary
// as long as any will be, beside the list itself after a search left nothing.
func toolList() fyne.CanvasObject {
	w, _ := words.Tool("jwt")
	items := []struct {
		title, summary string
		chosen         bool
		state          parts.State
		name           words.Key
	}{
		{w.Title, w.Summary, true, parts.Rest, words.CatSelected},
		{w.Title, w.Summary, false, parts.Rest, words.CatRest},
		{w.Title, w.Summary, false, parts.Hover, words.CatHover},
		{w.Title, w.Summary, false, parts.Focused, words.CatFocus},
		{words.T(words.CatSampleLong), words.T(words.CatSampleLong), false, parts.Rest, words.CatLongLabel},
	}
	var cells []fyne.CanvasObject
	for _, it := range items {
		cells = append(cells, parts.Width(look.RailWidth, labelled(it.name, parts.ToolItem(it.title, it.summary, it.chosen, it.state))))
	}
	empty := parts.NewToolList(words.T(words.ToolsHead), words.T(words.ToolsSearch), words.T(words.ToolsNoMatch),
		[]parts.ToolGroup{{Title: words.Category("tokens"), Tools: []parts.ToolEntry{{ID: "jwt", Title: w.Title, Summary: w.Summary}}}}, "jwt")
	empty.Filter(func(string) bool { return false })
	cells = append(cells, parts.Width(look.RailWidth, labelled(words.CatNothing, empty)))
	return parts.Card(words.T(words.CatToolList), nil, parts.Row(look.GapCard, cells[:3]...), parts.Row(look.GapCard, cells[3:]...))
}

// toolAnswer is a tool's answer in every kind of block: a check of each
// status, one with a sentence as long as they come, a table of fields with
// and without a judgement and with a value longer than its column, a block
// of code with a line longer than the card, and a paragraph.
func toolAnswer() fyne.CanvasObject {
	var checks []fyne.CanvasObject
	for _, s := range []model.Status{model.Fail, model.Warn, model.Unknown, model.Pass} {
		checks = append(checks, parts.Check(s, words.T(words.CatSampleLong)))
	}
	fields := parts.Fields([]parts.FieldRow{
		{Label: "Expires (exp)", Value: "2026-11-12 09:00:00 UTC", Note: "3 hours ago", Status: model.Fail},
		{Label: "Issued (iat)", Value: "2026-11-12 08:00:00 UTC", Note: "4 hours ago"},
		{Label: "Key ID", Value: "projects/qa-env/locations/global/keyRings/signing/cryptoKeys/jwt-signer/cryptoKeyVersions/7"},
		{Label: words.T(words.CatSampleLong), Value: words.T(words.CatSampleLong)},
	})
	code := "{\n  \"alg\": \"RS256\",\n  \"x5t\": \"" + strings.Repeat("0123456789abcdef", 8) + "\"\n}"
	return parts.Stack(look.GapCard,
		parts.Card(words.T(words.CatToolParts), nil, append(checks, fields)...),
		parts.Card(words.T(words.CatToolCode), parts.CopyButton(code, false), parts.CodeBlock(code),
			parts.Para(parts.Body, words.T(words.CatSampleLong))),
	)
}

// toolInput is a tool's input box with the line under it: empty with its
// hint, filled with a token longer than its width, after a paste over what it
// takes (ADR144), and disabled.
func toolInput() fyne.CanvasObject {
	token := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + strings.Repeat("eyJzdWIiOiJxYS11c2VyLTAwNDIifQ", 6) + ".c2lnbmF0dXJl"
	box := func(text string, refused, disabled bool) fyne.CanvasObject {
		e, _, field, _ := screens.ToolInput("jwt", 0)
		e.SetText(text)
		if disabled {
			e.Disable()
		}
		if refused {
			e.OnRefused()
		}
		return field
	}
	return parts.Card(words.T(words.CatToolInput), nil,
		labelled(words.CatEmpty, box("", false, false)),
		labelled(words.CatFilled, box(token, false, false)),
		labelled(words.CatTooLong, box("", true, false)),
		labelled(words.CatDisabled, box(token, false, true)),
	)
}

// ToolParts is the page of every part of the tools (D23) in every state:
// a page of its own beside Parts, because the tools will be dozens and
// one page holding every part of the window and of every tool is a page
// nobody reads to its end.
func ToolParts() fyne.CanvasObject {
	return page(words.CatToolsPage, parts.Stack(look.GapCard, tabs(), toolList(), toolInput(), toolAnswer()))
}

// Parts is the page of every part in every state, and the box to type in
// that should hold the keyboard when it is drawn.
func Parts(icon fyne.Resource, r model.Report) (fyne.CanvasObject, fyne.Focusable) {
	f, focus := fields()
	body := parts.Stack(look.GapCard,
		header(icon, r),
		parts.RowTop(look.GapCard, -1, marks(), badges()),
		buttons(),
		f,
		commands(r),
		matrix(r),
		rail(r),
		parts.Card(words.T(words.CatVerdict), nil, parts.Verdict(r)),
		screenStates(),
		saveDialogs(),
		authority(),
		toRun(r),
	)
	return page(words.CatParts, body), focus
}

// toRun is the card of commands to run: both lists with parts left to fill
// in, as the example report gives them, one list ready to paste with lines as
// long as a real one gets, and that list's Copy just pressed.
func toRun(r model.Report) fyne.CanvasObject {
	const file = "/home/jdoe/Certificates for the ticket/certdoctor-example.com-authority.pem"
	ready := model.ToRun{Yours: model.ToRunList{
		Lines: []string{
			"cat '" + file + "' >> '/home/jdoe/.local/share/virtualenvs/a-project-with-a-long-name/lib/python3.15/site-packages/certifi/cacert.pem'",
			"export NODE_EXTRA_CA_CERTS='" + file + "'",
		},
		Notes: []string{"every program reading this file trusts the certificate too, and whatever maintains it - " +
			"update-ca-certificates or update-ca-trust, when it is the distribution's bundle - rewrites the file and " +
			"drops a certificate appended here"},
	}}
	return parts.Card(words.T(words.CatToRun), nil, parts.Stack(look.GapCard,
		labelled(words.CatToRunBoth, screens.ToRun(r.Layers[5].ToRun())),
		labelled(words.CatToRunOne, screens.ToRun(ready)),
		labelled(words.CatCopied, parts.CommandLines(ready.Yours.Lines, true)),
	))
}

// authority is Save the authority's certificate (ADR166 point 4): what stands
// above the list of trust stores, offered and once saved, and its dialog in the steps
// that differ from a copy of the report - its own words when a file is in the
// way, the run of the diagnosis again with Cancel, and the command line's
// refusal of a file that is not one certificate.
func authority() fyne.CanvasObject {
	const (
		folder = `C:\Users\jdoe\Documents\Certificates for the ticket`
		name   = "certdoctor-example.com-authority.pem"
	)
	path := folder + `\` + name
	offered, _ := screens.AuthorityNote(screens.Authority{Offered: true})
	saved, _ := screens.AuthorityNote(screens.Authority{Saved: path})
	steps := []struct {
		name words.Key
		show func(*screens.SaveView)
	}{
		{words.CatTaken, func(v *screens.SaveView) { v.Taken(name) }},
		{words.CatRunning, func(v *screens.SaveView) {
			v.Running(fmt.Sprintf(words.T(words.RunningElapsed), "12", "60"), 0.2, true)
		}},
		{words.CatFailed, func(v *screens.SaveView) {
			v.Failed("--save-ca: " + path + " is already there and is not one PEM certificate, and --save-ca replaces only " +
				"a file that is - a trust store named by mistake would lose every certificate in it. Name a new file for the certificate.")
		}},
	}
	cells := []fyne.CanvasObject{
		parts.Width(look.DialogWidth, labelled(words.CatOffered, offered)),
		parts.Width(look.DialogWidth, labelled(words.CatSaved, saved)),
	}
	for _, s := range steps {
		o, v := screens.SaveDialog(screens.AuthorityCertificate(), folder, name)
		s.show(v)
		cells = append(cells, labelled(s.name, o))
	}
	return parts.Card(words.T(words.CatAuthority), nil, parts.Stack(look.GapCard, cells...))
}

// saveDialogs is the dialog Save report opens, in every step a copy goes
// through, with a folder and a name as long as a real one gets and the
// command line's own refusal at its full length.
func saveDialogs() fyne.CanvasObject {
	const (
		folder = `C:\Users\jdoe\Documents\Reports for the ticket`
		name   = "certdoctor-example.com-20261110T133005Z.html"
	)
	path := folder + `\` + name
	steps := []struct {
		name words.Key
		show func(*screens.SaveView)
	}{
		{words.CatAsking, func(v *screens.SaveView) { v.Asking() }},
		{words.CatUnusable, func(v *screens.SaveView) { v.Unusable(words.T(words.SaveForbidden)) }},
		{words.CatTaken, func(v *screens.SaveView) { v.Taken(name) }},
		{words.CatChoosing, func(v *screens.SaveView) { v.Choosing() }},
		{words.CatWriting, func(v *screens.SaveView) { v.Writing() }},
		{words.CatFailed, func(v *screens.SaveView) {
			v.Failed("moving the finished report to " + path + ": Access is denied.")
		}},
		{words.CatSaved, func(v *screens.SaveView) { v.Done(path) }},
	}
	var cells []fyne.CanvasObject
	for i, s := range steps {
		o, v := screens.SaveDialogFor(i%len(screens.SaveChoices()), folder, name)
		s.show(v)
		cells = append(cells, labelled(s.name, o))
	}
	return parts.Card(words.T(words.CatSave), nil, parts.Stack(look.GapCard, cells...))
}

// screenStates is the parts that stand for a state of a screen rather than for a
// piece of a report: the bar of time used, a fold closed and open, the
// menu, the notice for a page the desktop did not open, what the window
// says when it has nothing to show, and the card for when certdoctor itself
// could not run.
func screenStates() fyne.CanvasObject {
	tracks := parts.Row(look.GapCard,
		parts.Width(look.SheetColumn/2, labelled(words.CatTrackStart, parts.NewTrack(0))),
		parts.Width(look.SheetColumn/2, labelled(words.CatTrackHalf, parts.NewTrack(0.4))),
		parts.Width(look.SheetColumn/2, labelled(words.CatTrackFull, parts.NewTrack(1))),
		parts.Width(look.SheetColumn/2, labelled(words.CatChanging,
			parts.NewChanging(parts.BodyMuted, fmt.Sprintf(words.T(words.RunningElapsed), "12", "60")))),
	)
	fold := func(open bool, s parts.State, name words.Key) fyne.CanvasObject {
		return parts.Width(look.SheetColumn, labelled(name, parts.Fold(words.T(words.OptionsCard), words.T(words.OptionsClosed), open,
			parts.Para(parts.CaptionMuted, words.T(words.OptionsNote))).Pin(s)))
	}
	folds := parts.Stack(look.GapCard,
		parts.RowTop(look.GapCard, -1, fold(false, parts.Rest, words.CatRest), fold(false, parts.Hover, words.CatHover)),
		parts.RowTop(look.GapCard, -1, fold(false, parts.Focused, words.CatFocus), fold(true, parts.Hover, words.CatOpen)),
	)
	// The menu Save report opens, with one choice in each state the pointer
	// and the keyboard put it in.
	menu := func(row int, s parts.State, name words.Key) fyne.CanvasObject {
		m, rows := parts.Menu(screens.SaveChoices(), nil, nil)
		if row >= 0 {
			rows[row].Pin(s)
		}
		return labelled(name, m)
	}
	menus := parts.RowTop(look.GapCard, -1,
		menu(-1, parts.Rest, words.CatRest),
		menu(1, parts.Hover, words.CatHover),
		menu(0, parts.Focused, words.CatFocus),
	)
	notice := parts.Own(parts.Notice(words.T(words.LinkFailed), words.T(words.LinkFailedNote), words.RepositoryURL))
	problem := parts.Problem(words.T(words.RefusedTitle), "", words.T(words.RefusedTodo), words.T(words.CatSampleLong),
		parts.NewButton(parts.Primary, words.T(words.Back), theme.NavigateBackIcon(), nil))
	return parts.Card(words.T(words.CatStates), nil, tracks, folds, menus, notice, parts.Empty(words.T(words.EmptyLayer)), problem)
}
