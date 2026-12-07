package report

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// TestTheVerdictSaysWhatTheOlderOfferWasNeededFor - ADR159, decided by the
// owner on 2026-12-01: a suite only Go leaves out is a "but" after an address
// that stayed silent, a version the RFCs forbid is the cause of a failing run,
// and a server refusing every offer is a "but" about what could not be judged.
//
// The L4 lines are the ones probe S37 measured: static-rsa, tls-v1-0 and
// dh2048.badssl.com.
func TestTheVerdictSaysWhatTheOlderOfferWasNeededFor(t *testing.T) {
	suite := "the server completed a handshake only with TLS_RSA_WITH_AES_256_GCM_SHA384, which programs written in Go leave out unless configured to offer it - " + OlderSuiteClose
	version := "the server completed a handshake only at TLS 1.0, which RFC 8996 retired - programs written in Go and other clients following it refuse that unless configured to allow it"
	refused := "1 of 1 address(es) refused every TLS version and cipher suite this program can offer, down to TLS 1.0 - a server wanting one it lacks, such as DHE, ends the same way, so whether another client would complete it cannot be told here"
	silent := "2 of 4 address(es) accepted a connection - the 2 IPv6 did not answer within 10 s, so a program that tries them first waits that long before it moves on"
	trusted := row(layer.TrustMatrix, status.Pass, "", storeTrusting("curl"))
	nothing := LayerResult{ID: layer.TrustMatrix, Status: status.Unknown, Reason: status.ReasonNothingToCheck,
		Detail: "no certificate from the server reached this program, so there was nothing for any store to judge"}
	run := func(tcp, tls, trust LayerResult) []LayerResult {
		return []LayerResult{pass(layer.Context), pass(layer.Resolution), pass(layer.Proxy), tcp, tls, trust}
	}
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"a suite only Go leaves out: L4's line after but",
			run(pass(layer.TCP), row(layer.TLS, status.Warn, suite), trusted), layer.TLS,
			"Everything assessed passed, but " + suite + ". Warnings in 1 of 6 diagnostic layers."},
		{"and a silent address: L3 first, in layer order",
			run(row(layer.TCP, status.Warn, silent), row(layer.TLS, status.Warn, suite), trusted), layer.TCP,
			"Everything assessed passed, but " + silent + ". Warnings in 2 of 6 diagnostic layers."},
		{"the close on a layer that does not warn is not the line: the status decides",
			run(pass(layer.TCP), row(layer.TLS, status.Pass, suite), trusted), noLayer,
			everythingPassed},
		{"a version the RFCs forbid: L4 is the cause",
			run(pass(layer.TCP), row(layer.TLS, status.Fail, version), trusted), layer.TLS,
			"The server completed a handshake only at TLS 1.0, which RFC 8996 retired - programs written in Go and other clients following it refuse that unless configured to allow it."},
		{"every offer refused: what could not be judged, after but",
			run(pass(layer.TCP), LayerResult{ID: layer.TLS, Status: status.Unknown, Reason: status.ReasonUndetermined, Detail: refused}, nothing), layer.TLS,
			"Everything assessed passed, but " + refused + ". 1 of 6 diagnostic layers could not be assessed, and 1 had nothing to check."},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Assess(c.rows)
			if got.Sentence != c.want {
				t.Errorf("\n got %q\nwant %q", got.Sentence, c.want)
			}
			if got.Layer != c.about {
				t.Errorf("the verdict points at %q, want %q", got.Layer, c.about)
			}
		})
	}
}
