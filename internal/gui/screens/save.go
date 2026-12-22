package screens

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// SaveChoices is what Save report offers: the formats the command line
// writes a copy in, from the report this run made, in the order of
// request.SaveFormats - the list the dialog is opened with too.
func SaveChoices() []parts.MenuItem {
	items := make([]parts.MenuItem, len(request.SaveFormats))
	for i, f := range request.SaveFormats {
		items[i] = parts.MenuItem{Name: words.T(f.Name), Note: words.T(f.Note)}
	}
	return items
}

// Saving is what a save dialog saves, in its own words: a copy of the report
// in one format, or the authority's certificate. The dialog is one, and only
// these differ (GUI rule 2).
type Saving struct {
	Title, Note, Ending string
	// ChooseTitle is the title of the window that chooses the folder.
	ChooseTitle words.Key
	// TakenWhat is what to do about a file of that name in the folder, and
	// Failed the title of a file that was not written.
	TakenWhat, Failed words.Key
	// Writing is what the dialog says while the command line works.
	Writing words.Key
}

// ReportCopy is a copy of the report in format f.
func ReportCopy(f request.Format) Saving {
	return Saving{
		Title: fmt.Sprintf(words.T(words.SaveTitle), words.T(f.Name)), Note: words.T(f.Note), Ending: f.Ending,
		ChooseTitle: words.SaveChooseTitle, TakenWhat: words.SaveTakenWhat, Failed: words.SaveFailed,
		Writing: words.SaveWriting,
	}
}

// AuthorityCertificate is the certificate of the authority a store here
// trusts, which a run of the diagnosis saves (ADR166 point 4).
func AuthorityCertificate() Saving {
	return Saving{
		Title: words.T(words.AuthorityTitle), Note: words.T(words.AuthorityNote), Ending: request.AuthorityEnding,
		ChooseTitle: words.AuthorityChooseTitle, TakenWhat: words.AuthorityTakenWhat, Failed: words.AuthorityFailed,
		Writing: words.AuthorityRunning,
	}
}

// SaveView is a save dialog as whoever runs the window wires it: the folder
// and the name to type, Choose for the folder, Cancel and Save - and Close
// once the file is written. What it says is set from outside, one method a
// step, and nothing here decides which step it is on.
type SaveView struct {
	Folder, Name                *widget.Entry
	Choose, Cancel, Save, Close *parts.Button

	saving           Saving
	form             fyne.CanvasObject
	said, done       *fyne.Container
	asking, finished *fyne.Container
	// clock is the time a run that saves has taken, shown while it runs -
	// and running says the dialog shows it already.
	clock   clock
	running bool
}

// SaveDialog is the dialog that saves what saving says: what it saves, the
// folder and the name the file is written under - folder and name to start
// with - and Save as its one primary action. It stands over the report, as
// wide as the start screen's column.
func SaveDialog(saving Saving, folder, name string) (fyne.CanvasObject, *SaveView) {
	v := &SaveView{
		Folder: widget.NewEntry(),
		Name:   widget.NewEntry(),
		Choose: parts.NewButton(parts.Secondary, words.T(words.SaveChoose), theme.FolderOpenIcon(), nil),
		Cancel: parts.NewButton(parts.Secondary, words.T(words.Cancel), theme.CancelIcon(), nil),
		Save: parts.NewButton(parts.Primary, words.T(words.SaveButton), theme.DocumentSaveIcon(), nil).
			Fit(words.T(words.SaveButton), words.T(words.SaveReplace)),
		Close:  parts.NewButton(parts.Primary, words.T(words.SaveClose), nil, nil),
		saving: saving,
		said:   parts.Stack(0),
		done:   parts.Stack(look.GapRow),
		clock:  newClock(),
	}
	v.Folder.SetText(folder)
	v.Name.SetText(name)
	head := parts.Stack(look.GapTight,
		parts.Text(parts.Heading, saving.Title),
		parts.Para(parts.CaptionMuted, saving.Note),
	)
	v.form = parts.Form(
		parts.Field(words.T(words.SaveFolder), parts.RowGrow(look.GapInline, 0, v.Folder, v.Choose), ""),
		parts.Field(words.T(words.SaveName), v.Name, fmt.Sprintf(words.T(words.SaveEnding), saving.Ending)),
	)
	v.asking = parts.RowGrow(look.GapButtons, 0, parts.Gap(0), v.Cancel, v.Save)
	v.finished = parts.RowGrow(look.GapButtons, 0, parts.Gap(0), v.Close)
	v.said.Hide()
	v.done.Hide()
	v.finished.Hide()
	return parts.Width(look.DialogWidth, parts.Panel(look.Surface, look.EdgeControl, look.RadiusCard,
		parts.Pad(look.InsetCard, parts.Stack(look.GapCard, head, v.form, v.said, v.done, v.asking, v.finished)))), v
}

// SaveDialogFor is the dialog for choice of the menu SaveChoices makes - for
// whoever knows the menu and not the formats behind it, as the catalogue
// does.
func SaveDialogFor(choice int, folder, name string) (fyne.CanvasObject, *SaveView) {
	return SaveDialog(ReportCopy(request.SaveFormats[choice]), folder, name)
}

// ChooseTitle is the title of the window that chooses the folder.
func (v *SaveView) ChooseTitle() string { return words.T(v.saving.ChooseTitle) }

// Asking is the form with nothing said under it.
func (v *SaveView) Asking() { v.answer(nil, words.SaveButton, true) }

// Unusable is the form with why the folder or the name cannot be saved to.
func (v *SaveView) Unusable(why string) {
	v.answer(parts.Message(theme.ErrorIcon(), "", why), words.SaveButton, true)
}

// Taken is the form with the name of the file already in the folder, and
// with Save saying Replace.
func (v *SaveView) Taken(name string) {
	v.answer(parts.Message(theme.QuestionIcon(), fmt.Sprintf(words.T(words.SaveTaken), name), words.T(v.saving.TakenWhat)),
		words.SaveReplace, true)
}

// Choosing is the form while the system's own folder window is open: what is
// going on and where that window is when it does not show, and Cancel - the one
// thing that can be pressed until the answer comes.
func (v *SaveView) Choosing() {
	v.answer(parts.Message(theme.FolderOpenIcon(), words.T(words.SaveChoosing), words.T(words.SaveChoosingWhat)),
		words.SaveButton, false)
	v.Cancel.Enable()
}

// Writing is the form while the command line writes the file: nothing in it
// can be pressed or typed into until it is done.
func (v *SaveView) Writing() {
	v.answer(parts.Para(parts.BodyMuted, words.T(v.saving.Writing)), words.SaveButton, false)
}

// Running is the form while a run of the diagnosis saves the file: what it
// does, the time it has taken out of its limit (clock.show), and Cancel - the
// one thing that can be pressed, since a diagnosis can take its whole limit.
// Called again every second, it sets the time in place.
func (v *SaveView) Running(text string, share float32, bounded bool) {
	if !v.running {
		v.answer(parts.Stack(look.GapTight, parts.Para(parts.BodyMuted, words.T(v.saving.Writing)), v.clock.track, v.clock.time),
			words.SaveButton, false)
		v.Cancel.Enable()
		v.running = true
	}
	v.clock.show(text, share, bounded)
}

// Failed is the form with why the file was not written, to change and try
// again.
func (v *SaveView) Failed(why string) {
	v.answer(parts.Message(theme.ErrorIcon(), words.T(v.saving.Failed), why), words.SaveButton, true)
}

// Done is where the copy is, with Copy beside it, and Close in place of the
// form and its buttons.
func (v *SaveView) Done(path string) {
	v.done.Objects = []fyne.CanvasObject{
		parts.Message(theme.ConfirmIcon(), words.T(words.SaveDone), words.T(words.SaveDoneWhat)),
		parts.Command(path, false, "", "", nil),
	}
	v.done.Refresh()
	for _, o := range []fyne.CanvasObject{v.form, v.said, v.asking} {
		o.Hide()
	}
	v.done.Show()
	v.finished.Show()
}

// SetReady lets Save be pressed only when there is a folder and a name to
// save under.
func (v *SaveView) SetReady(ready bool) {
	if ready && !v.Folder.Disabled() {
		v.Save.Enable()
		return
	}
	v.Save.Disable()
}

// answer puts said under the form, or nothing, gives Save the words of label,
// and lets the form be used or not.
func (v *SaveView) answer(said fyne.CanvasObject, label words.Key, usable bool) {
	v.running = false
	if said == nil {
		v.said.Objects = nil
		v.said.Hide()
	} else {
		v.said.Objects = []fyne.CanvasObject{said}
		v.said.Show()
	}
	v.said.Refresh()
	v.Save.Label = words.T(label)
	v.Save.Refresh()
	for _, d := range []fyne.Disableable{v.Folder, v.Name, v.Choose, v.Cancel, v.Save} {
		if usable {
			d.Enable()
		} else {
			d.Disable()
		}
	}
}
