//go:build cgo

package main

import (
	"context"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/flow"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// copying is a text for the clipboard while the command line makes it: the
// button that asked, and how to end the run.
type copying struct {
	button *parts.Copier
	stop   context.CancelFunc
}

// copyTicket makes the text for a ticket from the report on the screen and puts
// it on the clipboard. The command line writes it, from the very report it
// wrote before, handed back with --from - as it does a saved copy, so no
// diagnosis runs and the window composes nothing itself (ADR189).
func (win *window) copyTicket(button *parts.Copier) {
	win.copyText(button, request.TicketArgs(), win.flow.Outcome().Document, words.TicketFailed)
}

// copyText runs the command line with args and input and puts what it prints on
// the clipboard, or says failed and why under the button.
//
// It ends within child.Grace, for the reason a saved copy does. A press while
// one is made is the same request, and starts nothing.
func (win *window) copyText(button *parts.Copier, args []string, input []byte, failed words.Key) {
	if win.copying != nil {
		return
	}
	ctx, stop := win.contextFor(flow.Run{Deadline: win.now().Add(child.Grace)})
	made := &copying{button: button, stop: stop}
	win.copying = made
	button.Making()
	win.wait(ctx, win.port, args, input, func(p child.Process) {
		if win.copying != made {
			return
		}
		win.leaveCopying()
		text, why := flow.Text(p)
		if why != "" {
			win.sayUnder(button.Button, words.T(failed), why, "")
			return
		}
		button.Put(text)
	})
}

// leaveCopying ends the making of a text, when one is made, and drops what
// comes of it: every other screen and the end of the window come through here. A
// text put on the clipboard after the person went on to something else would
// replace what they copied there since.
func (win *window) leaveCopying() {
	if win.copying == nil {
		return
	}
	win.copying.stop()
	win.copying.button.Stopped()
	win.copying = nil
}
