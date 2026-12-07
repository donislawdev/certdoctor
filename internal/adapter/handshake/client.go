package handshake

import (
	"crypto/x509/pkix"
	"encoding/asn1"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// A SERVER ASKING FOR A CLIENT CERTIFICATE - ADR161, decided by the owner on
// 2026-12-07.
//
// MEASURED WITH PROBE S38 (internal_tools/probes/s38_certyfikat_klienta, docs/17
// section 2t), Go 1.27.4 against Go and OpenSSL 4.1 servers and nginx at
// badssl.com:
//   - TLS 1.2, certificate required: the server reads our empty certificate
//     and ends the handshake with an alert, after its own certificates were
//     read. crypto/tls keeps them in ConnectionState after the failure.
//   - TLS 1.3, certificate required: our side of the handshake completes, and
//     the alert arrives on the first read, after about one handshake's time.
//   - an optional request, and nginx with ssl_verify_client on: the handshake
//     completes and nothing more arrives. nginx refuses in HTTP, and a program
//     sending no request cannot tell the two apart.
//
// THE REFUSAL IS RECOGNISED BY THE ORDER OF EVENTS, NEVER BY AN ALERT NUMBER:
// the type holding it is unexported in crypto/tls, the same wall probe S37 met.
// A request, then our empty certificate, then the server ending the connection
// once its own certificates were read.

// authorityLimit is how much of one authority's name a sentence may carry.
//
// A CEILING, BECAUSE THE SERVER CHOSE THE NAME. A request may name hundreds of
// authorities in up to 64 KiB, and the sentence carrying two of them is the one
// the verdict may quote.
const authorityLimit = 160

// askedBy is what a request for a client certificate named - ADR161 decision 4.
//
// THE NAMES ARE RENDERED BY certfacts.Name, the renderer of every subject and
// issuer in the report, so an authority in the sentence reads the way it reads
// in the chain. A name that is not a distinguished name is counted and not
// shown. Parsing stops at core.AuthoritiesShown names: the rest are only
// counted, so a hostile list costs one length, not a parse of each entry.
func askedBy(acceptable [][]byte) core.ClientCertificate {
	request := core.ClientCertificate{Asked: true, Named: len(acceptable)}
	for _, der := range acceptable {
		if len(request.Authorities) == core.AuthoritiesShown {
			break
		}
		if name, ok := authorityName(der); ok {
			request.Authorities = append(request.Authorities, name)
		}
	}
	return request
}

// authorityName renders one DER distinguished name from a request, or says it
// could not.
func authorityName(der []byte) (string, bool) {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &rdns); err != nil || len(rest) != 0 {
		return "", false
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdns)
	rendered := certfacts.Name(name)
	if rendered == "" {
		return "", false
	}
	return boundedTo(rendered, authorityLimit), true
}
