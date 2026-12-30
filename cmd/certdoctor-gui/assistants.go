//go:build cgo

package main

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/adapter/consent"
	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/screens"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// WHAT AI ASSISTANTS MAY DO (ADR195), on the Settings screen. It is no setting
// of this window: it is one file for the account, which "certdoctor mcp allow"
// in a terminal changes too and the server for assistants reads at every call.
// So it is read again each time the screen is shown, and every change is made to
// what the file holds then.

// consentOf is that file. Without a home folder there is no place for it, and a
// change says so.
func consentOf() consent.Store {
	store, err := consent.Open(output.WritePermission, file.IsRemote)
	if err != nil {
		return consent.At("", func(string, []byte) error { return err }, file.IsRemote)
	}
	return store
}

// assistantsCard is the card about them, wired.
type assistantsCard struct {
	win  *window
	view *screens.AssistantsView
	// showing says the window is putting the controls right, so what they
	// report is not a person's doing.
	showing bool
	// hosts and folder are what the two fields held when they were last looked
	// at, so only one that was typed in since is.
	hosts, folder string
	question      *folderQuestion
	app           int
	// clock waits settingsQuiet out after the last letter typed, and is nil
	// while nothing waits.
	clock *fyne.Animation
}

func (win *window) wireAssistants(v *screens.AssistantsView) {
	c := &assistantsCard{win: win, view: v}
	win.settings.assistants = c
	v.Read.OnChanged = c.ticked(assistants.Permission.Reading)
	v.Diagnose.OnChanged = c.ticked(assistants.Permission.Diagnosing)
	v.Mask.OnChanged = c.ticked(func(p assistants.Permission, on bool) assistants.Permission {
		p.Redact = on
		return p
	})
	v.Hosts.OnChanged = func(string) { c.typed() }
	v.Folder.OnChanged = func(string) { c.typed() }
	c.question = &folderQuestion{win: win, field: v.Folder, button: v.Choose, title: words.T(words.AssistantsFolderTitle)}
	c.question.drawn = func() { v.ShowChoosing(c.question.asking()) }
	v.Choose.OnTapped = c.question.pressed
	v.App.OnTapped = func() {
		win.menu(v.App, screens.AssistantApps(), func(i int) {
			c.app = i
			v.ShowApp(i)
			win.w.Canvas().Focus(v.Copy)
		})
	}
	v.Copy.OnTapped = func() {
		win.copyText(v.Copy, assistants.Apps()[c.app].SetupArgs(), nil, words.AssistantsCopyFailed)
	}
}

// show puts the card right by the file: the ticks, and the two fields as well
// when typed is true or nobody may type in them.
func (c *assistantsCard) show(typed bool) {
	p, err := c.win.consent.Load()
	c.showing = true
	c.view.ShowAllowed(p)
	if typed || !p.Read {
		c.view.ShowTyped(p)
		c.hosts, c.folder = c.view.Hosts.Text, c.view.Folder.Text
	}
	c.showing = false
	if c.question.asking() {
		c.view.ShowChoosing(true)
	}
	if err != nil {
		c.view.AllowNote.Refuse(words.T(words.AssistantsUnusable))
		return
	}
	c.view.AllowNote.Clear()
}

// ticked is a box ticked or unticked by a person, which edit makes of what is
// allowed. It counts at once: a box that takes something back must not wait.
func (c *assistantsCard) ticked(edit func(assistants.Permission, bool) assistants.Permission) func(bool) {
	return func(on bool) {
		if c.showing {
			return
		}
		// A folder chosen after this tick would answer to what stood before it.
		c.question.stop()
		c.settle()
		c.change(c.view.AllowNote, true, func(p assistants.Permission) assistants.Permission { return edit(p, on) })
	}
}

// change makes edit of what is allowed and shows what stands afterwards, which
// is what stood before when it could not be written. note says so then.
func (c *assistantsCard) change(note *parts.FieldNote, typed bool, edit func(assistants.Permission) assistants.Permission) {
	_, err := c.win.consent.Change(func(p assistants.Permission, _ error) (assistants.Permission, error) { return edit(p), nil })
	c.show(typed)
	if err != nil {
		note.Refuse(fmt.Sprintf(words.T(words.AssistantsNotSaved), err))
	}
}

// typed is a letter typed into one of the two fields: they are looked at once
// the typing stops, as the settings are.
func (c *assistantsCard) typed() {
	if c.showing {
		return
	}
	c.unwind()
	c.clock = afterQuiet(c.settle)
	c.clock.Start()
}

func (c *assistantsCard) unwind() {
	if c.clock != nil {
		c.clock.Stop()
		c.clock = nil
	}
}

// settle keeps what was typed since, or says under the field why it is not
// kept.
func (c *assistantsCard) settle() {
	c.unwind()
	if now := c.view.Hosts.Text; now != c.hosts {
		c.hosts = now
		c.keepHosts(strings.Trim(now, ", "))
	}
	if now := c.view.Folder.Text; now != c.folder {
		c.folder = now
		c.keepFolder(strings.TrimSpace(now))
	}
}

func (c *assistantsCard) keepHosts(typed string) {
	var hosts []string
	if typed != "" {
		var err error
		if hosts, err = assistants.ReadPatterns(typed); err != nil {
			c.view.HostsNote.Refuse(words.T(words.AssistantsHostsRefused))
			return
		}
	}
	c.view.HostsNote.Clear()
	c.change(c.view.HostsNote, false, func(p assistants.Permission) assistants.Permission {
		p.Hosts = assistants.With(nil, hosts)
		return p
	})
}

func (c *assistantsCard) keepFolder(typed string) {
	folder := typed
	if typed != "" {
		var err error
		if folder, err = c.win.consent.Folder(typed); err != nil {
			c.view.FolderNote.Refuse(words.T(words.AssistantsFolderRefused))
			return
		}
	}
	c.view.FolderNote.Clear()
	c.change(c.view.FolderNote, false, func(p assistants.Permission) assistants.Permission {
		// Taken back in a terminal while the folder was typed here: a folder
		// is no answer to that, and the card shows what stands.
		if !p.Read {
			return p
		}
		return p.Saving(folder)
	})
}

// leave is the screen being left, drawn again or closed: what was typed is
// looked at now and nothing waits.
func (c *assistantsCard) leave() {
	c.question.stop()
	if c.clock != nil {
		c.settle()
	}
}

// follow takes over what stood on the card before this one, when the screen was
// drawn again: the app chosen, and what was typed and not kept.
func (c *assistantsCard) follow(old *assistantsCard) {
	c.app = old.app
	c.view.ShowApp(c.app)
	if was := old.view.Hosts.Text; was != c.view.Hosts.Text {
		c.view.Hosts.SetText(was)
	}
	if was := old.view.Folder.Text; was != c.view.Folder.Text {
		c.view.Folder.SetText(was)
	}
}
