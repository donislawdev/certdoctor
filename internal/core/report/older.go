package report

import (
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// OlderSuiteClose ends L4's line about a server that completed a handshake
// only with a cipher suite programs written in Go leave out - ADR159. It lives
// here so that L4 writes it and olderSuite below recognises it from one
// spelling, the way EndingClose does.
const OlderSuiteClose = "other clients may still connect"

// olderSuite returns L4's line over a server that completed a handshake only
// with a cipher suite programs written in Go leave out, when that line is the
// layer's warning - ADR159, decided by the owner on 2026-12-01.
//
// MEASURED 2026-12-01 WITH PROBE S37: static-rsa.badssl.com and
// 3des.badssl.com completed a handshake only on the older offer. Without this
// clause the top line would read "Everything assessed passed" and a count of
// warnings, over a server every program written in Go refuses.
//
// AFTER silentAddress AND clientCertificateAsked, BEFORE certificateEnding:
// layer order among the warnings, the order L4's own line keeps within it, and
// the warning about later stays last. Recognised by the close L4
// writes it with, on a layer that warns.
func olderSuite(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == layer.TLS && r.Status == status.Warn && strings.HasSuffix(r.Detail, OlderSuiteClose) {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}
