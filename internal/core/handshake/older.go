package handshake

import (
	"fmt"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// olderTally is what the completed handshakes needed from the older offer -
// ADR159, decided by the owner.
//
// EVERY COMPLETED ADDRESS IS COUNTED, NOT ONLY THE CARRIER, for the reason the
// name is: one address that speaks only TLS 1.0 refuses every client sent to
// it, whatever the address beside it speaks.
type olderTally struct {
	// completed counts every address whose side arrived - a handshake that
	// completed, or a refusal for want of a client certificate (ADR161) - so a
	// sentence can say "1 of 2" rather than claiming the server as a whole.
	completed int
	// refused counts a version below TLS 1.2 or an RC4 suite - what the RFCs
	// forbid - and left a cipher suite only Go leaves out.
	refused, left int
	// firstRefused and firstLeft are the first such address in address order,
	// the one the sentence quotes.
	firstRefused, firstLeft Presented
}

// count records one address whose side arrived.
func (o *olderTally) count(shown Presented) {
	o.completed++
	switch shown.Older {
	case OlderVersion, OlderRC4:
		if o.refused == 0 {
			o.firstRefused = shown
		}
		o.refused++
	case OlderSuite:
		if o.left == 0 {
			o.firstLeft = shown
		}
		o.left++
	case OlderNone:
		// completed on what a current client offers
	}
}

// fails says a completed address needed something the RFCs forbid.
func (o olderTally) fails() bool { return o.refused > 0 }

// warns says a completed address needed a cipher suite only Go leaves out.
func (o olderTally) warns() bool { return o.left > 0 }

// detail is the layer's line about the older offer, the failure before the
// warning - empty when nothing older was needed.
//
// IT NAMES WHAT WAS AGREED AND THE RULE IT BREAKS, and the rule is a standard
// rather than a list of clients: which clients follow it is a claim this line
// cannot hold a source for, client by client (inviolable rule 18).
func (o olderTally) detail() string {
	shown, affected := o.firstLeft, o.left
	if o.refused > 0 {
		shown, affected = o.firstRefused, o.refused
	}
	if affected == 0 {
		return ""
	}
	who := "the server"
	if affected < o.completed {
		who = fmt.Sprintf("%d of %d address(es)", affected, o.completed)
	}
	// A SERVER THAT REFUSED US FOR WANT OF A CLIENT CERTIFICATE DID NOT
	// COMPLETE THE HANDSHAKE IT IS QUOTED FOR - ADR161 - so the line says what it
	// did: it answered.
	did := "completed a handshake"
	if shown.ClientCertificate.Refused {
		did = "answered"
	}
	switch shown.Older {
	case OlderVersion:
		return fmt.Sprintf("%s %s only at %s, which RFC 8996 retired - programs written in Go "+
			"and other clients following it refuse that unless configured to allow it", who, did, shown.Version)
	case OlderRC4:
		return fmt.Sprintf("%s %s only with %s, and RFC 7465 forbids RC4 - clients following "+
			"it refuse that", who, did, shown.CipherSuiteName)
	case OlderSuite, OlderNone:
		// OlderNone never arrives: affected counts only rows the older offer completed.
	}
	return fmt.Sprintf("%s %s only with %s, which programs written in Go leave out unless "+
		"configured to offer it - ", who, did, shown.CipherSuiteName) + report.OlderSuiteClose
}

// olderClause is what one row adds to its own summary when its handshake
// needed the older offer, so every surface printing summaries says which
// address it was - parity rule 12. The version and the suite are on the row.
func olderClause(shown Presented) string {
	switch shown.Older {
	case OlderVersion:
		return ", and it answered only at " + shown.Version
	case OlderRC4, OlderSuite:
		return ", and it answered only with an older cipher suite"
	case OlderNone:
		// nothing to add
	}
	return ""
}

// everyOfferDetail is the layer's line when no handshake completed and at
// least one address refused both offers - ADR159.
//
// DHE IS NAMED BECAUSE IT WAS MEASURED, not as a guess: probe S37 on
// 2026-12-01 found six badssl.com servers that offer only finite-field
// Diffie-Hellman, which go1.27.4 crypto/tls does not implement
// (key_agreement.go has RSA and ECDHE only), and OpenSSL 4.1 completed four.
func everyOfferDetail(refused, total int) string {
	return fmt.Sprintf("%d of %d address(es) refused every TLS version and cipher suite this program can offer, "+
		"down to TLS 1.0 - a server wanting one it lacks, such as DHE, ends the same way", refused, total) + undecided
}
