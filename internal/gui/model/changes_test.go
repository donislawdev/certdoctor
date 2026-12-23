package model

import (
	"slices"
	"testing"
)

// asked is a report with one trust layer of stores, in status s.
func asked(s Status, stores ...Store) Report {
	return Report{
		Verdict: Verdict{Status: s},
		Layers:  []Layer{{ID: "L4", Name: "TLS", Status: Pass}, {ID: "L5", Name: "Trust matrix", Status: s, Stores: stores}},
	}
}

// sent is a report whose server sent a leaf with this fingerprint.
func sent(fingerprint string) Report {
	r := asked(Pass)
	r.Layers[0].Findings = []Finding{{Summary: "no chain here"}, {Handshake: &Handshake{}},
		{Handshake: &Handshake{Chain: []Certificate{{Fingerprint: fingerprint}, {Fingerprint: "the issuer"}}}}}
	return r
}

// TestTheSameReportHasNoChanges - of every report the window's tests draw
// from. A difference found between a report and itself would be told to a
// person whose command did nothing.
func TestTheSameReportHasNoChanges(t *testing.T) {
	for _, name := range []string{"example-com.json", "untrusted-root.json", "wrong-host.json"} {
		r := read(t, name)
		if c := Compare(r, r); c.Count() != 0 || c.ResultChanged() || c.Gained() != 0 || c.Lost() != 0 {
			t.Errorf("%s differs from itself: %+v", name, c)
		}
	}
	// And a real difference is found between two of them, so the loop above
	// is not green because nothing is ever found.
	if c := Compare(read(t, "untrusted-root.json"), read(t, "wrong-host.json")); c.Gained() == 0 || c.Leaf == nil || len(c.Layers) == 0 {
		t.Errorf("two reports of two servers differ in %+v", c)
	}
}

// TestEveryWayAStoreCanChangeIsSaidAsWhatItIs - the store's answer in both
// runs, and what the counts under the verdict make of it.
func TestEveryWayAStoreCanChangeIsSaidAsWhatItIs(t *testing.T) {
	store := func(trust Trust) *Store { return &Store{Runtime: "java", Instance: "jdk-25", Trust: trust} }
	for _, c := range []struct {
		label        string
		was, is      *Store
		want         *StoreChange
		gained, lost int
	}{
		{"it trusts the server now", store(TrustNo), store(TrustYes), &StoreChange{Was: TrustNo, Is: TrustYes}, 1, 0},
		{"it was not assessed and trusts it", store(TrustNotAssessed), store(TrustYes), &StoreChange{Was: TrustNotAssessed, Is: TrustYes}, 1, 0},
		{"it stopped", store(TrustYes), store(TrustNo), &StoreChange{Was: TrustYes, Is: TrustNo}, 0, 1},
		{"nothing is known of it now", store(TrustYes), store(TrustNotAssessed), &StoreChange{Was: TrustYes, Is: TrustNotAssessed}, 0, 0},
		{"it checks nothing now", store(TrustYes), store(TrustUnchecked), &StoreChange{Was: TrustYes, Is: TrustUnchecked}, 0, 0},
		{"the same answer", store(TrustNo), store(TrustNo), nil, 0, 0},
		{"installed since", nil, store(TrustYes), &StoreChange{Is: TrustYes, New: true}, 0, 0},
		{"gone since", store(TrustYes), nil, &StoreChange{Was: TrustYes, Gone: true}, 0, 0},
	} {
		// A store that did not change stands in both, so neither run is one
		// that asked no store.
		other := Store{Runtime: "java", Instance: "jdk-21", Trust: TrustNo}
		run := func(s *Store) Report {
			if s == nil {
				return asked(Fail, other)
			}
			return asked(Fail, *s, other)
		}
		got := Compare(run(c.was), run(c.is))
		var want []StoreChange
		if c.want != nil {
			w := *c.want
			w.Runtime, w.Instance = "java", "jdk-25"
			want = []StoreChange{w}
		}
		if !slices.Equal(got.Stores, want) || got.Gained() != c.gained || got.Lost() != c.lost || got.Count() != len(want) {
			t.Errorf("%s: %+v, gained %d, lost %d, counted %d", c.label, got.Stores, got.Gained(), got.Lost(), got.Count())
		}
	}
}

// TestARunThatAskedNoStoreListsNone - the server did not answer the second
// time, and the layer's line says so once, not once for every program.
func TestARunThatAskedNoStoreListsNone(t *testing.T) {
	full, none := asked(Fail, Store{Runtime: "java", Trust: TrustNo}, Store{Runtime: "git", Trust: TrustYes}), asked(Unknown)
	for label, c := range map[string]Changes{"then it did": Compare(full, none), "then it did not": Compare(none, full)} {
		if len(c.Stores) != 0 || len(c.Layers) != 1 || !c.ResultChanged() || c.Count() != 2 {
			t.Errorf("%s: %+v", label, c)
		}
	}
}

// TestALayerIsAChangeWhenItsStatusIs - and one the earlier report did not
// have is not: there is nothing to say it went from.
func TestALayerIsAChangeWhenItsStatusIs(t *testing.T) {
	was, is := asked(Fail), asked(Pass)
	was.Layers[0].Detail, is.Layers[0].Detail = "1 of 1 completed in 40 ms", "1 of 1 completed in 52 ms"
	is.Layers = append(is.Layers, Layer{ID: "L6", Status: Fail})
	c := Compare(was, is)
	if len(c.Layers) != 1 || c.Layers[0].Was != Fail || c.Layers[0].Is.ID != "L5" || c.Layers[0].Is.Status != Pass {
		t.Errorf("the layers that changed are %+v", c.Layers)
	}
}

// TestAnotherCertificateIsTheServersOwn - the first of the chain, when both
// runs got one.
func TestAnotherCertificateIsTheServersOwn(t *testing.T) {
	if c := Compare(sent("aa"), sent("bb")); c.Leaf == nil || c.Leaf.Was.Fingerprint != "aa" || c.Leaf.Is.Fingerprint != "bb" || c.Count() != 1 {
		t.Errorf("aa and bb: %+v", c.Leaf)
	}
	for label, c := range map[string]Changes{
		"the same one": Compare(sent("aa"), sent("aa")), "none then": Compare(asked(Pass), sent("aa")), "none now": Compare(sent("aa"), asked(Pass)),
	} {
		if c.Leaf != nil {
			t.Errorf("%s: %+v", label, c.Leaf)
		}
	}
}

// TestAVariableThisWindowCannotSeeIsNamed - only while the store still does
// not trust the server and both runs gave the command: a person cannot have
// run one they were not given.
func TestAVariableThisWindowCannotSeeIsNamed(t *testing.T) {
	const setx, export = `setx NODE_EXTRA_CA_CERTS "C:\ca.pem"`, `export NODE_EXTRA_CA_CERTS='/ca.pem'`
	node := func(trust Trust, command string) Report {
		return asked(Fail, Store{Runtime: "node", Trust: trust, Command: command})
	}
	for _, c := range []struct {
		label   string
		was, is Report
		want    VariableCommand
	}{
		{"setx in both", node(TrustNo, setx), node(TrustNo, setx), ForAccount},
		{"with the file filled in between", node(TrustNo, "setx NODE_EXTRA_CA_CERTS <certificate.pem>"), node(TrustNo, setx), ForAccount},
		{"export in both", node(TrustNo, export), node(TrustNo, export), ForShell},
		{"it trusts the server now", node(TrustNo, setx), node(TrustYes, ""), NoVariable},
		{"given only now", node(TrustNo, ""), node(TrustNo, setx), NoVariable},
		{"a command that adds to a file", node(TrustNo, "keytool -importcert"), node(TrustNo, "keytool -importcert"), NoVariable},
	} {
		if got := Compare(c.was, c.is).Variable; got != c.want {
			t.Errorf("%s: %v, want %v", c.label, got, c.want)
		}
	}
}
