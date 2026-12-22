package output

import (
	"bytes"
	"encoding/pem"
	"regexp"
	"slices"
	"testing"
)

// oneBlock is a PEM certificate and nothing else, said without the library that
// isOneCertificate asks.
var oneBlock = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]*-----END CERTIFICATE-----$`)

// FuzzAFileThatIsReplacedHeldOneCertificateAndNothingElse is the promise
// --save-ca makes about a file already at its path (ADR166): what it writes over
// is one certificate, so nothing else anybody kept there is lost.
func FuzzAFileThatIsReplacedHeldOneCertificateAndNothingElse(f *testing.F) {
	whole := aPEM(1)
	for _, seed := range [][]byte{
		whole,
		slices.Concat([]byte("\r\n"), whole),
		slices.Concat(whole, aPEM(2)),
		whole[:len(whole)/2],
		slices.Concat(whole[:len(whole)/2], []byte("\n"), aPEM(2)),
		slices.Concat([]byte("Bag Attributes\n"), whole),
		slices.Concat(whole, []byte("# mine\n")),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x00}}),
		nil,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		if isOneCertificate(content) && !oneBlock.Match(bytes.TrimSpace(content)) {
			t.Fatalf("a file holding this would be replaced, and it is not one certificate alone:\n%q", content)
		}
	})
}
