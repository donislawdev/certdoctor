package probe

import (
	"crypto/x509"
	"testing"
	"time"
)

// AnchorOf picks the certificate --save-ca writes out - ADR166. A store that
// treats every entry as an anchor can end a path at an intermediate, and node
// takes nothing but a self-signed certificate as an anchor, so the self-signed
// end wins wherever a path offers one.
func TestTheSavedAnchorIsTheSelfSignedEndOfAPathWhenThereIsOne(t *testing.T) {
	from, until := atNoon().Add(-time.Hour), atNoon().Add(time.Hour)
	rootDER, rootKey := mint(t, "corp root", 1, nil, nil, true, from, until)
	middleDER, middleKey := mint(t, "corp issuing", 2, rootDER, rootKey, true, from, until)
	leafDER, _ := mint(t, "partner.test", 3, middleDER, middleKey, false, from, until)
	certificates := parsed(t, rootDER, middleDER, leafDER)
	root, middle, leaf := certificates[0], certificates[1], certificates[2]

	ending := [][]*x509.Certificate{{leaf, middle}}
	full := [][]*x509.Certificate{{leaf, middle, root}}

	if got := AnchorOf(nil); got != nil {
		t.Errorf("no path gave an anchor: %+v", got)
	}
	if got := AnchorOf([][]*x509.Certificate{{}}); got != nil {
		t.Errorf("an empty path gave an anchor: %+v", got)
	}
	if got := AnchorOf(ending); got == nil || got.CommonName != "corp issuing" || got.SelfSigned {
		t.Errorf("a path ending at an intermediate gave %+v, want that intermediate, not self-signed", got)
	}
	got := AnchorOf(append(ending, full...))
	if got == nil || got.CommonName != "corp root" || !got.SelfSigned {
		t.Fatalf("the path ending at the root came second and lost: %+v", got)
	}
	if !got.Complete() {
		t.Errorf("the anchor cannot be saved: %+v", got)
	}
	// A COPY, NOT A VIEW. The certificate's bytes belong to the store that
	// parsed them, and the file is written long after this call returns.
	root.Raw[len(root.Raw)-1] ^= 0xff
	if got.DER[len(got.DER)-1] == root.Raw[len(root.Raw)-1] {
		t.Error("the saved bytes changed with the store's copy")
	}
}
