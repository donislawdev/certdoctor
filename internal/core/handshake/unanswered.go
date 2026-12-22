package handshake

import (
	"errors"
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// NotTLS - SOMETHING ANSWERED THE HANDSHAKE, AND IT DOES NOT SPEAK TLS.
//
// FOUND 2026-12-22 BY USING THE PROGRAM: https://example.com:80/ read "refused
// every TLS version and cipher suite this program can offer" with the exit code
// of a run that could not tell. The server had refused nothing - it answered in
// plain HTTP - and the older offer asked it the same question a second time.
//
// IT IS HELD AGAINST THE ADDRESS, NOT LEFT OPEN - ADR181, decided by the owner.
// The bytes arrived and are not a TLS record, so no client completes a
// handshake there, whatever versions and cipher suites it has.
type NotTLS struct {
	// PlainHTTP says the answer started the way an HTTP response does. It picks
	// the advice and never the status: the URL may only need http://.
	PlainHTTP bool
}

func (n NotTLS) Error() string {
	const said = "the server answered the TLS handshake with something that is not TLS"
	if n.PlainHTTP {
		return said + ", and it looks like plain HTTP"
	}
	return said
}

// Silent - THE CONNECTION OPENED AND NOT ONE BYTE CAME BACK to the handshake.
//
// IT IS NARROWER THAN ErrTimeout, which is every other handshake the deadline
// ended. "Nothing answered" is said only where nothing did: a server that
// started a handshake and stopped in the middle did answer.
type Silent struct {
	// Waited is how long this address was given, from the hello to the deadline.
	Waited time.Duration
}

func (s Silent) Error() string {
	return "the connection opened, and nothing answered the TLS handshake " + within(s.Waited)
}

// within is a silence of this layer in the words L3 has for its own.
//
// TO THE NEAREST, WHERE report.Within ROUNDS DOWN. One limit covers the
// connection and the handshake after it, so what is left for the handshake is
// always a little under it, and a limit of 10 s would read as 9.
func within(waited time.Duration) string {
	step := time.Second
	if waited < step {
		step = 10 * time.Millisecond
	}
	return report.Within(waited.Round(step).Milliseconds())
}

// blamed counts the addresses whose failure says WHAT IS THERE, so that a layer
// where no handshake completed can name the cause instead of the count -
// ADR181. The ones that say nothing about a server are in unheard, which is
// asked first.
type blamed struct {
	// notTLS answered with something else, and http is how many of those looked
	// like plain HTTP.
	notTLS, http int
	// silent answered nothing, and shortest is the shortest wait among them: the
	// line says it of all of them, and every one waited at least that long.
	silent   int
	shortest time.Duration
}

// count records one address that did not complete a handshake.
func (b *blamed) count(err error) {
	var other NotTLS
	var silent Silent
	switch {
	case errors.As(err, &other):
		b.notTLS++
		if other.PlainHTTP {
			b.http++
		}
	case errors.As(err, &silent):
		if b.silent == 0 || silent.Waited < b.shortest {
			b.shortest = silent.Waited
		}
		b.silent++
	}
}

// detail is the layer's line when no address completed a handshake and every
// one of them can be held to that. The verdict quotes it at the top of the
// report, so it names the cause and what to do next.
//
// AN ANSWER THAT IS NOT TLS GOES BEFORE A SILENCE. It is a fact about what
// listens there, and a silence has more than one explanation - which its own
// line says, because from this side they look the same.
//
// "http:// instead of https://, or" KEEPS ITS PUNCTUATION AWAY FROM A WORD: a
// word right after "://" is masked under --redact as a host.
func (b blamed) detail(total, port int) string {
	switch {
	case b.notTLS > 0 && b.http == b.notTLS:
		return fmt.Sprintf("%d of %d address(es) answered the TLS handshake on port %d with something that is not TLS "+
			"and looks like plain HTTP - the URL may need http:// instead of https://, or another port",
			b.notTLS, total, port)
	case b.notTLS > 0:
		return fmt.Sprintf("%d of %d address(es) answered the TLS handshake on port %d with something that is not TLS - "+
			"check the port: a service that does not start with TLS, such as mail or SSH, answers this way",
			b.notTLS, total, port)
	case b.silent > 0:
		return fmt.Sprintf("%d of %d address(es) accepted the connection on port %d and sent nothing back to the TLS handshake "+
			"%s - a server that is stuck and a firewall that drops the handshake look the same from here",
			b.silent, total, port, within(b.shortest))
	}
	return fmt.Sprintf("none of the %d address(es) completed a TLS handshake", total)
}
