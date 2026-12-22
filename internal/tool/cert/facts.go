package cert

import (
	"crypto/sha1" //nolint:gosec // G505: the thumbprint Windows shows is SHA-1
	"crypto/x509"
	"encoding/hex"
	"time"

	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// Certificate is one certificate as Data carries it. The names the report's
// certificates have - subject, issuer, dns_names, not_before, not_after,
// fingerprint_sha256, is_ca - mean the same here; every list is an empty
// array rather than null when the certificate has none of it.
type Certificate struct {
	// Number counts the certificates of the input from 1, read or not.
	Number         int      `json:"number"`
	Subject        string   `json:"subject"`
	Issuer         string   `json:"issuer"`
	SerialNumber   string   `json:"serial_number"`
	NotBefore      string   `json:"not_before"`
	NotAfter       string   `json:"not_after"`
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`
	IsCA           bool     `json:"is_ca"`
	// MaxPathLength is how many authorities may stand below this one, null
	// when it is not an authority or sets no limit.
	MaxPathLength      *int      `json:"max_path_length"`
	SelfSigned         bool      `json:"self_signed"`
	PublicKey          PublicKey `json:"public_key"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	KeyUsage           []string  `json:"key_usage"`
	ExtendedKeyUsage   []string  `json:"extended_key_usage"`
	FingerprintSHA256  string    `json:"fingerprint_sha256"`
	// FingerprintSHA1 is what Windows calls the thumbprint.
	FingerprintSHA1 string `json:"fingerprint_sha1"`
	// SPKISHA256 is the pin of RFC 7469 section 2.4: base64 of the SHA-256
	// of the SubjectPublicKeyInfo.
	SPKISHA256            string   `json:"spki_sha256"`
	SubjectKeyID          *string  `json:"subject_key_id"`
	AuthorityKeyID        *string  `json:"authority_key_id"`
	IssuingCertificateURL []string `json:"issuing_certificate_urls"`
	OCSPServers           []string `json:"ocsp_servers"`
	CRLDistributionPoints []string `json:"crl_distribution_points"`
}

// PublicKey is a certificate's key - the shape the tools share.
type PublicKey = certfacts.PublicKey

// describe is the Data of one certificate the library read.
func describe(e entry) Certificate {
	c := e.cert
	return Certificate{
		Number:                e.number,
		Subject:               certfacts.Name(c.Subject),
		Issuer:                certfacts.Name(c.Issuer),
		SerialNumber:          serialHex(c),
		NotBefore:             c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:              c.NotAfter.UTC().Format(time.RFC3339),
		DNSNames:              texts(c.DNSNames),
		IPAddresses:           addresses(c),
		EmailAddresses:        texts(c.EmailAddresses),
		URIs:                  uris(c),
		IsCA:                  c.IsCA,
		MaxPathLength:         pathLength(c),
		SelfSigned:            certfacts.SelfSigned(c),
		PublicKey:             certfacts.Key(c.PublicKey, c.PublicKeyAlgorithm),
		SignatureAlgorithm:    certfacts.SignatureAlgorithm(c.Raw, c.SignatureAlgorithm),
		KeyUsage:              certfacts.KeyUsages(c.KeyUsage),
		ExtendedKeyUsage:      certfacts.ExtendedKeyUsages(c.ExtKeyUsage, c.UnknownExtKeyUsage),
		FingerprintSHA256:     certfacts.FingerprintSHA256(c.Raw),
		FingerprintSHA1:       thumbprint(c),
		SPKISHA256:            spkiPin(c),
		SubjectKeyID:          hexOrNull(c.SubjectKeyId),
		AuthorityKeyID:        hexOrNull(c.AuthorityKeyId),
		IssuingCertificateURL: texts(c.IssuingCertificateURL),
		OCSPServers:           texts(c.OCSPServer),
		CRLDistributionPoints: texts(c.CRLDistributionPoints),
	}
}

// thumbprint is the SHA-1 of the certificate's bytes, which Windows shows as
// its thumbprint (X509Certificate2.Thumbprint is "generated using the SHA1
// algorithm", Microsoft, read 2026-11-13).
func thumbprint(c *x509.Certificate) string {
	sum := sha1.Sum(c.Raw) //nolint:gosec // G401: the thumbprint Windows shows is SHA-1
	return hex.EncodeToString(sum[:])
}

// spkiPin is the pin of RFC 7469 section 2.4: the SHA-256 of the DER of the
// SubjectPublicKeyInfo, in base64 - what certificate pinning compares.
func spkiPin(c *x509.Certificate) string { return certfacts.SPKIPin(c.RawSubjectPublicKeyInfo) }

// serialHex is the serial number as the bytes of its magnitude in lower case
// hex - 01eee6..., with the leading zero Windows and OpenSSL show, where a
// number written in base 16 would drop it.
func serialHex(c *x509.Certificate) string {
	if c.SerialNumber.Sign() == 0 {
		return "00"
	}
	return hex.EncodeToString(c.SerialNumber.Bytes())
}

// texts is what the certificate says in a list, as text. The library checks
// that a host name and an e-mail address are ASCII, and takes the addresses of
// the issuer, OCSP and the revocation list as whatever bytes stand there.
func texts(list []string) []string {
	out := []string{}
	for _, s := range list {
		out = append(out, spec.AsText(s))
	}
	return out
}

func hexOrNull(b []byte) *string {
	if len(b) == 0 {
		return nil
	}
	s := hex.EncodeToString(b)
	return &s
}

func addresses(c *x509.Certificate) []string {
	out := []string{}
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func uris(c *x509.Certificate) []string {
	out := []string{}
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

// pathLength is the limit of RFC 5280 section 4.2.1.9 as the library reads
// it: -1, or 0 without MaxPathLenZero, means none was set.
func pathLength(c *x509.Certificate) *int {
	if !c.IsCA || c.MaxPathLen < 0 || c.MaxPathLen == 0 && !c.MaxPathLenZero {
		return nil
	}
	n := c.MaxPathLen
	return &n
}

// servesTLS says whether a certificate may be a TLS server's by its purposes.
func servesTLS(c *x509.Certificate) bool {
	return certfacts.ServesTLS(c.ExtKeyUsage, c.UnknownExtKeyUsage)
}
