package handshake

import (
	"fmt"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// clientTally is what the servers whose side arrived said about authenticating
// us - ADR161, decided by the owner on 2026-12-07.
//
// EVERY SUCH ADDRESS IS COUNTED, NOT ONLY THE CARRIER, for the reason the name
// is: a client sent to the one address that refuses it is refused, whatever
// the address beside it does.
type clientTally struct {
	// arrived counts every address whose side arrived, so a sentence can say
	// "1 of 2" rather than claiming the server as a whole.
	arrived int
	// refused counts the addresses that refused us when we sent no
	// certificate, and asked the ones that asked and went on.
	refused, asked int
	// first is the request the sentence quotes: the first refusal in address
	// order, or the first request when nothing refused.
	first ClientCertificate
}

// count records one address whose side arrived.
func (c *clientTally) count(shown Presented) {
	c.arrived++
	request := shown.ClientCertificate
	switch {
	case request.Refused:
		if c.refused == 0 {
			// A REFUSAL TAKES THE SENTENCE FROM A REQUEST: the failure is what
			// the layer reports, so it is what gets quoted.
			c.first = request
		}
		c.refused++
	case request.Asked:
		if c.refused == 0 && c.asked == 0 {
			c.first = request
		}
		c.asked++
	}
}

// refuses says an address refused us for want of a client certificate.
func (c clientTally) refuses() bool { return c.refused > 0 }

// asks says an address asked for a client certificate and went on without one.
func (c clientTally) asks() bool { return c.asked > 0 }

// detail is the layer's line about a request for a client certificate - the
// refusal before the request, empty when nothing asked.
//
// IT NAMES WHAT THE SERVER ASKED FOR, because "a certificate" alone leaves a
// person not knowing which one to get - ADR161 decision 4. The refusal says
// that trust does not help: no store on this machine makes a server accept a
// client it has refused.
//
// THE REQUEST THAT WENT ON IS NOT A PASS - ADR161 decision 1. Measured with
// probe S38: nginx at client-cert-missing.badssl.com asks, goes on, and turns
// the request away in HTTP with 400. A server asking optionally answers the
// same here, and this program sends no request, so the line says what may
// happen rather than what will.
func (c clientTally) detail() string {
	affected := c.refused
	if affected == 0 {
		affected = c.asked
	}
	if affected == 0 {
		return ""
	}
	who := "the server"
	if affected < c.arrived {
		who = fmt.Sprintf("%d of %d address(es)", affected, c.arrived)
	}
	if c.refused > 0 {
		return fmt.Sprintf("%s asked for a client certificate%s and refused this program, which sent none - a client "+
			"without a certificate the server accepts is refused here whatever it trusts", who, authorities(c.first))
	}
	return fmt.Sprintf("%s asked for a client certificate%s and completed the handshake when this program sent none - "+
		"it may still refuse a request made without one, so ", who, authorities(c.first)) + report.ClientCertificateClose
}

// AuthoritiesShown is how many authorities a sentence names - ADR161 decision
// 4: two, and the number of the rest. Exported so the adapter keeps no more
// than that of what a server chose to send.
const AuthoritiesShown = 2

// authorities is the part of a sentence naming what the request asked for.
//
// THE CEILING IS KEPT HERE TOO, not only in the adapter that fills the list:
// the sentence is this package's, and a longer list handed in by a future
// adapter must not put a hundred names on the line the verdict quotes.
func authorities(request ClientCertificate) string {
	shown := request.Authorities
	if len(shown) > AuthoritiesShown {
		shown = shown[:AuthoritiesShown]
	}
	rest := max(request.Named-len(shown), 0)
	switch {
	case len(shown) == 0 && rest == 0:
		return " without naming an authority"
	case len(shown) == 0:
		return fmt.Sprintf(" issued by one of %d authority(ies) it names", rest)
	case len(shown) == 1 && rest == 0:
		return " issued by " + shown[0]
	case len(shown) == 1:
		return fmt.Sprintf(" issued by %s or by one of %d more authority(ies) it names", shown[0], rest)
	case rest == 0:
		return fmt.Sprintf(" issued by %s or by %s", shown[0], shown[1])
	}
	return fmt.Sprintf(" issued by %s, by %s or by one of %d more authority(ies) it names", shown[0], shown[1], rest)
}

// refusedReason is the row's NotCompleted when the server refused us for want
// of a client certificate - ADR161.
const refusedReason = "the server asked for a client certificate and refused this program, which sent none"

// clientClause is what one row adds to its own summary about a request for a
// client certificate, so every surface printing summaries shows it - parity
// rule 12. Until ADR161 the request was visible only in --json (OBS173).
func clientClause(request ClientCertificate) string {
	switch {
	case request.Refused:
		return ", then it asked for a client certificate and refused this program, which sent none"
	case request.Asked:
		return ", and it asked for a client certificate"
	}
	return ""
}
