package report

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// TestTheVerdictSaysAServerAskedForAClientCertificate - ADR161, decided by the
// owner on 2026-12-07: a request the handshake did not enforce is a "but" after
// a silent address and before an older suite, and a refusal is the cause of a
// failing run in L4's words.
//
// The request is the one probe S38 measured at client-cert-missing.badssl.com:
// the handshake completes and HTTP answers 400.
func TestTheVerdictSaysAServerAskedForAClientCertificate(t *testing.T) {
	asked := "the server asked for a client certificate issued by CN=BadSSL Client Root Certificate Authority,O=BadSSL,L=San Francisco,ST=California,C=US and completed the handshake when this program sent none - it may still refuse a request made without one, so " + ClientCertificateClose
	refused := "the server asked for a client certificate issued by CN=S38 client CA and refused this program, which sent none - a client without a certificate the server accepts is refused here whatever it trusts"
	suite := "the server completed a handshake only with TLS_RSA_WITH_AES_256_GCM_SHA384, which programs written in Go leave out unless configured to offer it - " + OlderSuiteClose
	silent := "2 of 4 address(es) accepted a connection - the 2 IPv6 did not answer within 10 s, so a program that tries them first waits that long before it moves on"
	trusted := row(layer.TrustMatrix, status.Pass, "", storeTrusting("curl"))
	run := func(tcp, tls LayerResult) []LayerResult {
		return []LayerResult{pass(layer.Context), pass(layer.Resolution), pass(layer.Proxy), tcp, tls, trusted}
	}
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"a request the handshake did not enforce: L4's line after but",
			run(pass(layer.TCP), row(layer.TLS, status.Warn, asked)), layer.TLS,
			"Everything assessed passed, but " + asked + ". Warnings in 1 of 6 diagnostic layers."},
		{"and a silent address: L3 first, in layer order",
			run(row(layer.TCP, status.Warn, silent), row(layer.TLS, status.Warn, asked)), layer.TCP,
			"Everything assessed passed, but " + silent + ". Warnings in 2 of 6 diagnostic layers."},
		{"the close on a layer that does not warn is not the line: the status decides",
			run(pass(layer.TCP), row(layer.TLS, status.Pass, asked)), noLayer,
			everythingPassed},
		{"an older suite's line is still its own rung",
			run(pass(layer.TCP), row(layer.TLS, status.Warn, suite)), layer.TLS,
			"Everything assessed passed, but " + suite + ". Warnings in 1 of 6 diagnostic layers."},
		{"a refusal: L4 is the cause",
			run(pass(layer.TCP), row(layer.TLS, status.Fail, refused)), layer.TLS,
			"The server asked for a client certificate issued by CN=S38 client CA and refused this program, which sent none - a client without a certificate the server accepts is refused here whatever it trusts."},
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
