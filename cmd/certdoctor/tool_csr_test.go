package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/exitcode"
)

// testRequest is a certificate signing request for cli.example.test, as DER.
func testRequest(t testing.TB) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "cli.example.test"}, DNSNames: []string{"cli.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestTheRequestToolReadsBytesEveryWay holds ADR154 at the command line: a
// DER file, PEM piped, and a request document carrying the input csr as text
// and as base64 all reach the decoder, and the window reads what comes out.
func TestTheRequestToolReadsBytesEveryWay(t *testing.T) {
	everyWay(t, "csr", "csr", "CERTIFICATE REQUEST", testRequest(t), func(t *testing.T, form string, data []byte) {
		var read struct {
			Form    string `json:"form"`
			Request struct {
				Subject  string   `json:"subject"`
				DNSNames []string `json:"dns_names"`
			} `json:"request"`
		}
		if err := json.Unmarshal(data, &read); err != nil || read.Form != form ||
			read.Request.Subject != "CN=cli.example.test" || len(read.Request.DNSNames) != 1 {
			t.Errorf("data %s (%v)", data, err)
		}
	})
}

// TestARequestIsNotAskedForAtATerminalAndACertificateIsSentOn: a request has
// many lines and no Enter that ends it, so a terminal with nothing piped is
// told how to give it; and a certificate given in its place ends with CONFIG
// and the tool that reads it.
func TestARequestIsNotAskedForAtATerminalAndACertificateIsSentOn(t *testing.T) {
	run := toolRun(nil, ptr("-----BEGIN CERTIFICATE REQUEST-----\n"), nil, "tool", "csr")
	if run.code != exitcode.Config || strings.Contains(run.stderr.String(), "Paste") ||
		!strings.Contains(run.stderr.String(), "name a file with --file") {
		t.Errorf("exit %d, stderr %q", run.code, run.stderr.String())
	}
	certificate := toolRun(nil, nil, map[string]string{"c.cer": string(testCertificate(t))}, "tool", "csr", "--file",
		"c.cer")
	if certificate.code != exitcode.Config || !strings.Contains(certificate.stderr.String(), "certdoctor tool cert") {
		t.Errorf("a certificate: exit %d, stderr %q", certificate.code, certificate.stderr.String())
	}
	help := toolRun(nil, nil, nil, "tool", "csr", "--help").stdout.String()
	if !strings.Contains(help, "certdoctor tool csr --file request.csr") {
		t.Errorf("help:\n%s", help)
	}
}
