package report

import (
	"fmt"
)

// TLSHandshake is what one address presented when the connection was upgraded.
//
// ONE ROW PER ADDRESS, AND THE FULL CHAIN ON ONE OF THEM - ADR45. Measured on
// 2026-08-17: every address of example.com and of cloudflare.com presented a
// byte-identical leaf, so agreement is the norm and repeating four chains would
// be four times the page for none of the information. MatchesFirstAddress
// carries the comparison instead, and a false there is a finding rather than a
// footnote: it is the only signal this program has for a middlebox sitting on
// one path and not another.
type TLSHandshake struct {
	// Address and Port are present on every row, including one where nothing
	// happened - a row that cannot be attributed is a row nobody can act on.
	Address string
	Port    int
	// Completed says whether a handshake happened at all.
	Completed bool
	// NotCompleted is the short English phrase saying why not, and is set only
	// when Completed is false. Silence about a failure is forbidden - inviolable
	// rule 1 - so the two fields are checked against each other below.
	//
	// A ROW THAT DID NOT COMPLETE CARRIES NOTHING ELSE, WITH ONE EXCEPTION -
	// ADR161, decided by the owner, schema 2.6. A server that refused this
	// program for want of a client certificate did so after its own side
	// arrived, so that row carries ClientCertificateRequested and everything the
	// server presented.
	NotCompleted string

	// Version is the negotiated version as a name, and it is the ONE place in
	// this program where a name rather than a number is the identity. The reason
	// is that the set is closed and tiny - four values, standardised, unchanged
	// for years - unlike the cipher suite registry, which is open and large. A
	// consumer branching on the version string is branching on a closed list;
	// one branching on a cipher name would be parsing our rendering of a number.
	Version string
	// CipherSuite is the IANA number that came off the wire. THE NUMBER IS THE
	// FACT - inviolable rule 19. Branch on this.
	CipherSuite uint16
	// CipherSuiteName is our rendering of that number, for a person reading the
	// report. Never branch on it.
	CipherSuiteName string
	// ALPN is the protocol agreed, or empty when none was.
	ALPN string
	// ServerName is what WE sent in SNI - ours, not theirs. It says which name
	// the certificate below was chosen for.
	ServerName string
	// ClientCertificateRequested says the server asked us to authenticate. It is
	// one of the commonest causes of "works in the browser, fails in the tool",
	// and it is invisible from a browser that already holds a certificate. On a
	// row that did not complete it says the server refused us for want of one -
	// ADR161.
	ClientCertificateRequested bool
	// LeafFingerprintSHA256 is present on every completed row, including the ones
	// that carry no chain, because it is what the comparison below is made of.
	LeafFingerprintSHA256 string
	// ChainComplete is a STRUCTURAL verdict answered from the presented bytes
	// alone: the issuer of the leaf is among the certificates that arrived, or
	// the leaf signed itself. No trust store is consulted, which is exactly why
	// this question belongs to L4 and trust does not.
	ChainComplete bool
	// MatchesFirstAddress is nil on the row carrying the chain and set on every
	// other completed row.
	MatchesFirstAddress *bool
	// NameCovered says whether THIS row's leaf covers the name the run asked
	// for, by subjectAltName - ADR106. It is set on every row that presented a
	// leaf, carrier or not, because each address presented its own, and nil
	// where nothing was presented.
	//
	// FALSE ALSO WHEN THE NAME IS ONLY IN THE COMMON NAME. RFC 9525 section 2
	// forbids identifying a server that way, so the name is not covered by the
	// rules in force - the layer says WARN rather than FAIL for that case, and
	// the row's summary says which of the two it is.
	NameCovered *bool
	// Chain is what the server sent, leaf first, on one row only.
	Chain []Certificate
}

// breach is the half of this body that is PROHIBITIONS, and that is where its
// value is - the same shape the resolution and connection bodies have.
func (t *TLSHandshake) breach() string {
	switch {
	case t.Address == "":
		return "carries no address, and a row nobody can attribute is a row nobody can act on"
	case t.Port < 1 || t.Port > 65535:
		return fmt.Sprintf("reports port %d, which is not a port", t.Port)
	}

	if !t.Completed {
		// NOTHING WAS NEGOTIATED, SO NOTHING MAY BE FILLED IN. A version beside a
		// handshake that did not happen is a measurement of something that did
		// not occur - the same rule that keeps a duration off a connection which
		// never left this machine.
		switch {
		case t.NotCompleted == "":
			return "says no handshake completed and does not say why, and silence about a failure is forbidden"
		case t.ClientCertificateRequested:
			// THE ONE ROW THAT DID NOT COMPLETE AND STILL DESCRIBES WHAT ARRIVED -
			// ADR161. The server refused us for want of a client certificate after
			// it agreed a version and sent its certificates, so the row is held to
			// the rules of a row that presented something, all of them.
			if t.Version == "" || t.LeafFingerprintSHA256 == "" {
				return "says the server refused for want of a client certificate and does not say what it agreed and presented before it refused"
			}
			return t.presentedBreach()
		case t.Version != "" || t.CipherSuite != 0 || t.ALPN != "":
			return "says no handshake completed and still reports what was negotiated, which would be a measurement of something that did not happen"
		case len(t.Chain) != 0 || t.LeafFingerprintSHA256 != "":
			return "says no handshake completed and still carries a certificate, which nothing could have presented"
		case t.ChainComplete:
			return "says no handshake completed and calls the chain complete, and there was no chain"
		case t.NameCovered != nil:
			return "says no handshake completed and still says whether a certificate covers the name, and none arrived"
		}
		return ""
	}

	if t.NotCompleted != "" {
		return "says the handshake completed and also says why it did not"
	}
	return t.presentedBreach()
}

// presentedBreach is the half of breach about what a server presented: on a
// row that completed, and on the one that did not and still holds what arrived
// - ADR161.
func (t *TLSHandshake) presentedBreach() string {
	switch {
	case t.LeafFingerprintSHA256 == "":
		// A COMPLETED HANDSHAKE THAT PRESENTED NO CERTIFICATE IS LEGAL - OBS78,
		// ADR66, and this rule used to refuse it. TLS 1.3 session resumption and
		// the anonymous suites produce exactly that state, and the row was thrown
		// away for it - taking every other row of the layer with it, because a
		// finding the contract refuses discards the whole layer. So the report
		// said "the layer broke its own contract" about a server that behaved
		// legally. It is the family of ADR47: our own rule refusing somebody
		// else's correct behaviour and reporting it as our own not knowing.
		//
		// WHAT IS STILL REFUSED IS THE HALF-FILLED ROW. Nothing was presented, so
		// nothing that describes a certificate may be filled in - the same rule
		// the not-completed branch above applies to what was negotiated.
		switch {
		case len(t.Chain) != 0:
			return "says nothing was presented and still carries a chain, so it contradicts itself about what arrived"
		case t.MatchesFirstAddress != nil:
			return "says nothing was presented and still compares what it presented against the first address"
		case t.ChainComplete:
			return "says nothing was presented and calls the chain complete, and there was no chain"
		case t.NameCovered != nil:
			return "says nothing was presented and still says whether it covers the name"
		}
		return ""
	case len(t.Chain) > 0 && t.MatchesFirstAddress != nil:
		return "carries the full chain and a comparison against the first address, and the row carrying the chain IS the first address"
	case len(t.Chain) == 0 && t.MatchesFirstAddress == nil:
		return "carries neither the chain nor a comparison against the one that does, so it says nothing about what this address presented"
	case len(t.Chain) > 0 && t.Chain[0].FingerprintSHA256 != t.LeafFingerprintSHA256:
		return "reports a leaf fingerprint that is not the fingerprint of the first certificate in its own chain"
	}
	for i, c := range t.Chain {
		if c.Issuer == "" {
			// THE SUBJECT IS DELIBERATELY NOT CHECKED HERE ANY MORE - ADR47. It
			// used to be, and that rule refused a certificate RFC 5280 requires to
			// look exactly that way. The issuer stays required because the same
			// RFC forbids an empty one, so it can only mean a malformed
			// certificate or a defect here.
			return fmt.Sprintf("carries a certificate at position %d with no issuer at all, which RFC 5280 forbids - "+
				"so nothing can say who signed it", i)
		}
		if c.FingerprintSHA256 == "" {
			return fmt.Sprintf("carries a certificate at position %d with no fingerprint, and the fingerprint is the evidence every claim about who signed the chain has to travel with", i)
		}
	}
	if t.NameCovered == nil {
		// THE ONE PLACE A FORGOTTEN WIRE SHOWS - ADR106. A leaf arrived and
		// nothing says whether it fits the name, and a row read as "no
		// complaint" would be the false reassurance OBS162 measured. Asked last,
		// so a row broken in a more specific way is refused in those words.
		return "presented a certificate and does not say whether it covers the name this run asked for"
	}
	return ""
}
