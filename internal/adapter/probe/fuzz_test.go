package probe

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"testing"
)

// FuzzWhatAFileSaysAboutItselfIsAKnownWord reads two files other people wrote:
// the header of a program, for the machine it is built for, and os-release, for
// the name of the distribution. Both answers are printed in a row, so an answer
// is a word this program knows or nothing.
func FuzzWhatAFileSaysAboutItselfIsAKnownWord(f *testing.F) {
	pe := make([]byte, 0x48)
	copy(pe, "MZ")
	pe[0x3c] = 0x40
	copy(pe[0x40:], "PE\x00\x00\x64\xaa")
	for _, seed := range [][]byte{
		pe, append([]byte("MZ"), make([]byte, 0x3e)...),
		append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 13)...),
		{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}, {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2},
		[]byte("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"), []byte("ID='rhel'\nID=\"\n"), []byte("ID=\x1b[31m\n"), nil,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if machine := machineOf(data); !slices.Contains([]string{"", "x86", "x64", "arm64"}, machine) {
			t.Fatalf("%q is built for %q", data, machine)
		}
		if id := idFrom(data); !validID(id) {
			t.Fatalf("%q names the distribution %q", data, id)
		}
	})
}

// FuzzNothingInAStoreHidesACertificateAfterIt reads a trust store with anything
// at all before one good certificate. A person's bundle collects cut blocks,
// notes and keys over the years, and a certificate missed because of what
// stands above it would make this program tell them to add one they have.
func FuzzNothingInAStoreHidesACertificateAfterIt(f *testing.F) {
	good, leaf := anchorAndLeaf(f)
	whole, _ := pem.Decode(good)
	for _, seed := range [][]byte{
		nil, good, good[:len(good)/2], bundleOf(f, leaf), bundleOf(f, []byte{0x30, 0x00}), []byte("# my roots\n"),
		[]byte("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----"), []byte("-----BEGIN X-----\nA: b\n\n"),
		// Found by this target on 2026-12-23: Go's reader answers that nothing
		// is left below an entry like this one (certfacts.NextPEM).
		[]byte("-----BEGIN -----\n-----END :"),
		bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")), {0xff, 0xfe, 0x2d, 0x00},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, before []byte) {
		store := slices.Concat(before, []byte("\n"), good)
		for _, selfSignedOnly := range []bool{false, true} {
			_, _, stored, anchors, skipped := anchorsIn(store, selfSignedOnly)
			if !slices.ContainsFunc(stored, func(c *x509.Certificate) bool { return bytes.Equal(c.Raw, whole.Bytes) }) {
				t.Fatalf("the certificate after this is not read:\n%q", before)
			}
			if anchors > len(stored) || (!selfSignedOnly && anchors != len(stored)) || skipped.count != len(skipped.subjects) {
				t.Fatalf("%d anchors of %d certificates, %d unread with %d subjects, from\n%q",
					anchors, len(stored), skipped.count, len(skipped.subjects), before)
			}
		}
	})
}
