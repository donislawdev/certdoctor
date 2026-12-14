package probe

import (
	"crypto/x509"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// AnchorOf is the certificate a path this store built ends at, for --save-ca to
// write out - ADR166. Nil for no path.
//
// A PATH ENDING AT A SELF-SIGNED CERTIFICATE IS TAKEN WHEN THERE IS ONE. A store
// that treats every entry as an anchor can end a path at an intermediate it
// holds, and only a self-signed certificate ends a chain for every runtime this
// program writes commands for - node takes no other (ADR111 part 3). Among paths
// alike in that, the first one the library built is taken.
func AnchorOf(paths [][]*x509.Certificate) *report.Anchor {
	var chosen *report.Anchor
	for _, path := range paths {
		if len(path) == 0 {
			continue
		}
		anchor := anchorFrom(path[len(path)-1])
		if anchor.SelfSigned {
			return anchor
		}
		if chosen == nil {
			chosen = anchor
		}
	}
	return chosen
}

// anchorFrom copies one certificate out of the bytes it was parsed from.
func anchorFrom(certificate *x509.Certificate) *report.Anchor {
	return &report.Anchor{
		DER:               slices.Clone(certificate.Raw),
		CommonName:        certificate.Subject.CommonName,
		FingerprintSHA256: certfacts.FingerprintSHA256(certificate.Raw),
		SelfSigned:        certfacts.SelfSigned(certificate),
	}
}
