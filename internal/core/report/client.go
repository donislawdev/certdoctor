package report

import (
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// ClientCertificateClose ends L4's line about a server that asked for a client
// certificate and completed the handshake without one - ADR161. It lives here
// so that L4 writes it and clientCertificateAsked below recognises it from one
// spelling, the way OlderSuiteClose does.
const ClientCertificateClose = "a client that has no certificate the server accepts can be turned away"

// clientCertificateAsked returns L4's line over a server that asked for a
// client certificate and completed the handshake when none was sent, when that
// line is the layer's warning - ADR161, decided by the owner on 2026-12-07.
//
// MEASURED 2026-12-07 ON THE BINARY: client-cert-missing.badssl.com asks for a
// certificate, completes the handshake and answers a request without one with
// HTTP 400, and the top line read "Everything assessed passed". This program
// sends no request, so the line cannot say the server will refuse - it says
// that it may.
//
// AFTER silentAddress AND BEFORE olderSuite: layer order among the warnings,
// and within L4 the order the layer's own line keeps. Recognised by the close
// L4 writes it with, on a layer that warns. A server that refused fails L4,
// and the cause rung quotes that line instead.
func clientCertificateAsked(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == layer.TLS && r.Status == status.Warn && strings.HasSuffix(r.Detail, ClientCertificateClose) {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}
