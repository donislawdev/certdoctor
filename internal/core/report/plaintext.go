package report

import (
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// PlaintextTarget is L4's line over a target given as an http:// address -
// ADR100. It names the scheme rather than the server, because the server was
// never asked, and it says what to type instead. It lives here so that L4
// writes it and targetWithoutTLS below recognises it from one spelling, the way
// ClientCertificateClose does.
//
// EVERY "://" IN IT IS FOLLOWED BY A SPACE, AND THAT IS MEASURED RATHER THAN
// STYLE. The first wording had "http://," and under --redact the comma came out
// as [host-2]: the masking reads whatever follows a scheme up to the next space
// as a host name - OBS152.
const PlaintextTarget = "the target was given as an http:// address, which does not use TLS, so no handshake was attempted - give the https:// address to diagnose TLS"

// targetWithoutTLS returns L4's line over a target that does not use TLS -
// ADR162, decided by the owner on 2026-12-07.
//
// MEASURED 2026-12-07 ON THE BINARY: http://example.com read "Everything
// assessed passed" and a count. Since the tail counts L4 and L5 there as layers
// that had nothing to check rather than as layers that could not be assessed,
// nothing else in the top line would say that TLS was never looked at - and a
// person who typed http:// by mistake reads "passed" and stops.
//
// AFTER credentialsDemand, BEFORE EVERY OTHER "BUT": among the clauses about
// what was not judged, in layer order. Of the clauses below only silentAddress
// can stand beside this one, and that warning stays in its row and in the count
// of warnings - one "but", as platformStoreUndetermined explains.
//
// RECOGNISED BY THE WHOLE LINE, on L4 with nothing to check. The line is this
// package's own constant, so this is one spelling compared rather than words
// searched for, and masking leaves it as it is.
func targetWithoutTLS(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == layer.TLS && r.Status == status.Unknown &&
			r.Reason == status.ReasonNothingToCheck && r.Detail == PlaintextTarget {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}
