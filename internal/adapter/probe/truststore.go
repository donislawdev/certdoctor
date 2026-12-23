package probe

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"slices"

	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// This file is what Python's truststore hands Windows, for the programs that
// ask through it - pip, and Conda when its settings say so, ADR112 and ADR183.

// EndsAChain says a PEM bundle holds a self-signed certificate, the only kind
// that ends a chain on truststore's exclusive engine - measured with probe S28,
// where an intermediate alone in PIP_CERT was refused on Windows.
//
// ONE THE GO LIBRARY CANNOT READ MAY BE SUCH A CERTIFICATE, so a list holding it
// is not one that cannot close the chain, and the row does not take the answer
// of Windows for it - ADR128.
func EndsAChain(bundle []byte) bool {
	for rest := bundle; ; {
		var block *pem.Block
		if block, rest = certfacts.NextPEM(rest); block == nil {
			return false
		}
		if certificate, err := x509.ParseCertificate(block.Bytes); err != nil || SelfSigned(certificate) {
			return true
		}
	}
}

// keyUsageID is the object identifier of the key usage extension, RFC 5280
// section 4.2.1.3.
var keyUsageID = asn1.ObjectIdentifier{2, 5, 29, 15}

// AuthoritiesOnly keeps the certificates of a PEM bundle that Python would hand
// Windows as roots.
//
// truststore PASSES get_ca_certs, AND THAT LIST HOLDS AUTHORITIES ONLY: the
// function skips every certificate X509_check_ca turns down - Modules/_ssl.c of
// CPython's 3.15 branch, read 2026-10-27 - and check_ca in
// crypto/x509/v3_purp.c of OpenSSL's openssl-3.5 branch, read the same day, says
// which: none whose key usage leaves out certificate signing, one whose basic
// constraints say CA, and without basic constraints a self-issued version 1
// certificate or one with a key usage that allows signing. So a server's own
// certificate pinned in the file named for verification is a root to OpenSSL on
// Linux, and none to pip on Windows.
//
// WHAT IS LEFT OUT, NAMED: OpenSSL calls a version 1 certificate self-signed by
// its names, its key identifiers and the algorithm of its signature, and only
// the names are compared here; and a Netscape certificate type marking a CA,
// which Go does not read, is not taken as one.
//
// ONE THE GO LIBRARY CANNOT READ IS KEPT, for the verifier to count - ADR128.
// Whether Python would hand it to Windows cannot be told from here.
func AuthoritiesOnly(bundle []byte) []byte {
	var kept bytes.Buffer
	for rest := bundle; ; {
		var block *pem.Block
		if block, rest = certfacts.NextPEM(rest); block == nil {
			break
		}
		if certificate, err := x509.ParseCertificate(block.Bytes); err == nil && !authority(certificate) {
			continue
		}
		_ = pem.Encode(&kept, block)
	}
	return kept.Bytes()
}

// authority is check_ca's answer for one certificate - AuthoritiesOnly has the
// source.
func authority(c *x509.Certificate) bool {
	usage := slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(keyUsageID) })
	switch {
	case usage && c.KeyUsage&x509.KeyUsageCertSign == 0:
		return false
	case c.BasicConstraintsValid:
		return c.IsCA
	case c.Version == 1:
		return bytes.Equal(c.RawSubject, c.RawIssuer)
	}
	return usage
}
