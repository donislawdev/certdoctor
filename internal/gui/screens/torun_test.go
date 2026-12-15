package screens

import (
	"slices"
	"testing"

	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TestTheCommandsToRunFollowTheTrustMatrix looks at every layer of a report
// whose stores give commands to run as yourself and as administrator: the
// card of commands is on the trust layer's page and no other, after the trust
// matrix - a person reads who signed and which stores refuse before the lines
// that add the signer - with both of its lists. A layer whose stores give no
// command has no such card.
func TestTheCommandsToRunFollowTheTrustMatrix(t *testing.T) {
	newApp(t)
	r := fixture(t, "untrusted-root.json")
	at := trustAt(r.Layers)
	if at < 0 {
		t.Fatal("the fixture has no trust matrix")
	}
	if run := r.Layers[at].ToRun(); len(run.Yours.Lines) == 0 || len(run.Admin.Lines) == 0 {
		t.Fatalf("the fixture's stores do not give commands in both lists: %+v", run)
	}
	card := words.T(words.ToRunCard)
	for i, l := range r.Layers {
		got := texts(layerDetail(l, -1, nil))
		has := slices.Index(got, card)
		if (has >= 0) != (i == at) {
			t.Errorf("layer %s has the card of commands: %v", l.ID, has >= 0)
		}
		if i != at {
			continue
		}
		if matrix := slices.Index(got, words.T(words.MatrixCard)); matrix < 0 || matrix > has {
			t.Errorf("the card of commands is at %d, the trust matrix at %d - want it after the matrix", has, matrix)
		}
		for _, list := range []words.Key{words.ToRunYours, words.ToRunAdmin} {
			if !slices.Contains(got, words.T(list)) {
				t.Errorf("the card of commands has no %q", words.T(list))
			}
		}
	}

	silent := r.Layers[at]
	silent.Stores = slices.Clone(silent.Stores)
	for i := range silent.Stores {
		silent.Stores[i].Command = ""
	}
	if slices.Contains(texts(layerDetail(silent, -1, nil)), card) {
		t.Error("a trust layer whose stores give no command has the card of commands")
	}
}
