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

// ticketText is the text for a ticket while the command line makes it: the
// button that asked, and how to end the run.
type ticketText struct {
	button *parts.Copier
	stop   context.CancelFunc
}

// copyTicket makes the text for a ticket from the report on the screen and puts
// it on the clipboard. The command line writes it, from the very report it
// wrote before, handed back with --from - as it does a saved copy, so no
// diagnosis runs and the window composes nothing itself (ADR189).
//
// It ends within child.Grace, for the reason a saved copy does. A press while
// one is made is the same request, and starts nothing.
func (win *window) copyTicket(button *parts.Copier) {
	if win.ticket != nil {
		return
	}
	ctx, stop := win.contextFor(flow.Run{Deadline: win.now().Add(child.Grace)})
	made := &ticketText{button: button, stop: stop}
	win.ticket = made
	button.Making()
	win.wait(ctx, win.port, request.TicketArgs(), win.flow.Outcome().Document, func(p child.Process) {
		if win.ticket != made {
			return
		}
		win.leaveTicket()
		text, why := flow.Ticket(p)
		if why != "" {
			win.sayUnder(button.Button, words.T(words.TicketFailed), why, "")
			return
		}
		button.Put(text)
	})
}

// leaveTicket ends the making of a text, when one is made, and drops what comes
// of it: every other screen and the end of the window come through here. A text
// put on the clipboard after the person went on to something else would replace
// what they copied there since.
func (win *window) leaveTicket() {
	if win.ticket == nil {
		return
	}
	win.ticket.stop()
	win.ticket.button.Stopped()
	win.ticket = nil
}
