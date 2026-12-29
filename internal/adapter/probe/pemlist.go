package probe

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"

	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// The labels a certificate stands under in a file OpenSSL reads -
// PEM_X509_INFO_read_bio_ex in crypto/pem/pem_info.c of OpenSSL's openssl-4.1
// branch, read 2026-12-29 at
// https://github.com/openssl/openssl/blob/openssl-4.1/crypto/pem/pem_info.c , and
// measured the same day with probe S52 from OpenSSL 1.1.1 to 4.1.
const (
	pemCertificate = "CERTIFICATE"
	pemOldLabel    = "X509 CERTIFICATE"
	// pemTrusted is a certificate with OpenSSL's own settings after it: the uses it
	// is trusted for and the uses it is refused for.
	pemTrusted = "TRUSTED CERTIFICATE"
)

// EachOnce is a list of certificates and those of every PEM list given, as one
// PEM bundle, each certificate once: the directory of a distribution holds the
// very certificates its file does, and the verifier counts every block it reads.
func EachOnce(ders [][]byte, lists ...[]byte) []byte {
	var b bytes.Buffer
	seen := map[string]bool{}
	add := func(der []byte) {
		if seen[string(der)] {
			return
		}
		seen[string(der)] = true
		_ = pem.Encode(&b, &pem.Block{Type: pemCertificate, Bytes: der})
	}
	for _, der := range ders {
		add(der)
	}
	for _, list := range lists {
		eachBlock(list, func(block *pem.Block) {
			if block.Type == pemCertificate || block.Type == pemOldLabel {
				add(block.Bytes)
			}
		})
	}
	return b.Bytes()
}

// TrustedCertificates are the certificates a list holds under OpenSSL's own label
// TRUSTED CERTIFICATE, as an ordinary PEM bundle WITHOUT the settings that stand
// after each of them.
//
// THOSE SETTINGS CAN REFUSE THE VERY CHAIN THE CERTIFICATE CLOSES, so what this
// returns says only which chains such a list could close, never that it does.
func TrustedCertificates(list []byte) []byte {
	var b bytes.Buffer
	eachBlock(list, func(block *pem.Block) {
		var certificate asn1.RawValue
		if block.Type != pemTrusted {
			return
		}
		if _, err := asn1.Unmarshal(block.Bytes, &certificate); err == nil {
			_ = pem.Encode(&b, &pem.Block{Type: pemCertificate, Bytes: certificate.FullBytes})
		}
	})
	return b.Bytes()
}

// eachBlock hands over every PEM block of a list this program can read.
func eachBlock(list []byte, use func(*pem.Block)) {
	for {
		var block *pem.Block
		if block, list = certfacts.NextPEM(list); block == nil {
			return
		}
		use(block)
	}
}
