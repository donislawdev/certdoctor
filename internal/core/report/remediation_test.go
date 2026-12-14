package report

import (
	"strings"
	"testing"
)

// --save-ca - ADR166. An anchor is written to disk and named in a command, so
// one without its bytes or with a fingerprint that is not one would put an
// empty file or a broken alias in front of a person.
func TestAnAnchorIsCompleteOnlyWithItsBytesAndAWholeFingerprint(t *testing.T) {
	whole := "3f2a1b9c" + strings.Repeat("0", 56)
	for _, c := range []struct {
		name   string
		anchor Anchor
		want   bool
	}{
		{"bytes and a whole fingerprint", Anchor{DER: []byte{0x30}, FingerprintSHA256: whole}, true},
		{"no bytes", Anchor{FingerprintSHA256: whole}, false},
		{"a fingerprint cut short", Anchor{DER: []byte{0x30}, FingerprintSHA256: whole[:63]}, false},
		{"a fingerprint in capitals", Anchor{DER: []byte{0x30}, FingerprintSHA256: strings.ToUpper("abcdef") + whole[6:]}, false},
		{"a fingerprint with a colon", Anchor{DER: []byte{0x30}, FingerprintSHA256: "3f:" + whole[3:]}, false},
	} {
		if got := c.anchor.Complete(); got != c.want {
			t.Errorf("%s: Complete is %v, want %v", c.name, got, c.want)
		}
	}
}

// Only a row that, all said, trusts the chain hands over the anchor its path
// ended at: a refusal, an unjudged row and a row whose judgement was withdrawn
// afterwards keep theirs, so nothing they hold is ever saved.
func TestOnlyAStoreThatTrustsHandsOverItsAnchor(t *testing.T) {
	anchor := &Anchor{DER: []byte{0x30}, FingerprintSHA256: strings.Repeat("a", 64)}
	yes, no := true, false
	for _, c := range []struct {
		name  string
		store TrustStore
		hands bool
	}{
		{"a store that trusts", TrustStore{TrustsPresentedChain: &yes, Anchor: anchor}, true},
		{"a store that refuses", TrustStore{TrustsPresentedChain: &no, Anchor: anchor}, false},
		{"a store not judged", TrustStore{Anchor: anchor}, false},
		{"a store whose judgement was withdrawn", TrustStore{TrustsPresentedChain: &yes, NotAssessed: "x", Anchor: anchor}, false},
		{"a store that trusts and kept no anchor", TrustStore{TrustsPresentedChain: &yes}, false},
	} {
		if got := c.store.TrustedAnchor(); (got == anchor) != c.hands {
			t.Errorf("%s: TrustedAnchor is %v", c.name, got)
		}
	}
}
