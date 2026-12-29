package document

import (
	"slices"
	"testing"
)

// asReport is a report with one trust layer of stores, in status s.
func asReport(s Status, stores ...Store) Report {
	return Report{
		Verdict: Verdict{Status: s},
		Layers:  []Layer{{ID: "L4", Name: "TLS", Status: Pass}, {ID: "L5", Name: "Trust matrix", Status: s, Stores: stores}},
	}
}

// sent is a report whose server sent a leaf with this fingerprint.
func sent(fingerprint string) Report {
	r := asReport(Pass)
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
		{"it was not assessed and trusts it", store(TrustNotAssessed), store(TrustYes), &StoreChange{Was: TrustNotAssessed, Is: TrustYes}, 0, 0},
		{"it stopped", store(TrustYes), store(TrustNo), &StoreChange{Was: TrustYes, Is: TrustNo}, 0, 1},
		{"nothing is known of it now", store(TrustYes), store(TrustNotAssessed), &StoreChange{Was: TrustYes, Is: TrustNotAssessed}, 0, 0},
		{"it checks nothing now", store(TrustYes), store(TrustUnchecked), &StoreChange{Was: TrustYes, Is: TrustUnchecked}, 0, 0},
		{"the same answer", store(TrustNo), store(TrustNo), nil, 0, 0},
		{"installed since", nil, store(TrustYes), &StoreChange{Is: TrustYes, New: true}, 0, 0},
		{"gone since", store(TrustYes), nil, &StoreChange{Was: TrustYes, Gone: true}, 0, 0},
		{"there since, and not assessed", nil, store(TrustNotAssessed), nil, 0, 0},
		{"gone since, and not assessed before", store(TrustNotAssessed), nil, nil, 0, 0},
	} {
		// A store that did not change stands in both, so neither run is one
		// that asked no store.
		other := Store{Runtime: "java", Instance: "jdk-21", Trust: TrustNo}
		run := func(s *Store) Report {
			if s == nil {
				return asReport(Fail, other)
			}
			return asReport(Fail, *s, other)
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
	full, none := asReport(Fail, Store{Runtime: "java", Trust: TrustNo}, Store{Runtime: "git", Trust: TrustYes}), asReport(Unknown)
	for label, c := range map[string]Changes{"then it did": Compare(full, none), "then it did not": Compare(none, full)} {
		if len(c.Stores) != 0 || len(c.Layers) != 1 || !c.ResultChanged() || c.Count() != 2 {
			t.Errorf("%s: %+v", label, c)
		}
	}
}

// TestAFamilyThatGaveNoAnswerIsNotReadAsOneThatWasNotThere - its programs ran
// past the limit in one of the runs, so that run has one row named after the
// family. The stores the other run found are not assessed in it, which is not
// the same as not on the machine, a family neither run answered for is no change
// at all, and neither is one the other run did not find. A family that was asked
// and is not there is another matter, whatever else the run could not ask.
func TestAFamilyThatGaveNoAnswerIsNotReadAsOneThatWasNotThere(t *testing.T) {
	git := Store{Runtime: "git", Instance: "/usr/bin/git", Trust: TrustNo}
	node := Store{Runtime: "node", Instance: "/usr/bin/node", Trust: TrustNo}
	python := func(trust Trust) Store { return Store{Runtime: "python", Instance: "/usr/bin/python3", Trust: trust} }
	pip := Store{Runtime: "pip", Instance: "/usr/bin/python3", Trust: TrustNo}
	none := Store{Runtime: "java", Instance: "java", Trust: TrustNotAssessed}
	found := []Store{git, {Runtime: "java", Instance: "jdk-21", Trust: TrustYes}, {Runtime: "java", Instance: "jdk-25", Trust: TrustNo}}
	for _, c := range []struct {
		label   string
		was, is []Store
		want    []StoreChange
	}{
		{"then", []Store{git, none}, found, []StoreChange{
			{Runtime: "java", Instance: "jdk-21", Was: TrustNotAssessed, Is: TrustYes},
			{Runtime: "java", Instance: "jdk-25", Was: TrustNotAssessed, Is: TrustNo}}},
		{"now", found, []Store{git, none}, []StoreChange{
			{Runtime: "java", Instance: "jdk-21", Was: TrustYes, Is: TrustNotAssessed},
			{Runtime: "java", Instance: "jdk-25", Was: TrustNo, Is: TrustNotAssessed}}},
		{"then, and another program was installed since", []Store{git, none}, []Store{git, node}, []StoreChange{
			{Runtime: "node", Instance: "/usr/bin/node", Is: TrustNo, New: true}}},
		{"now, and another program was taken off since", []Store{git, node}, []Store{git, none}, []StoreChange{
			{Runtime: "node", Instance: "/usr/bin/node", Was: TrustNo, Gone: true}}},
		{"in both", []Store{git, none}, []Store{git, none}, nil},
		{"now, and the other run found none of it", []Store{git}, []Store{git, none}, nil},
		{"and it is the only row", []Store{none}, []Store{git}, []StoreChange{
			{Runtime: "git", Instance: "/usr/bin/git", Is: TrustNo, New: true}}},
		{"one python then, so nobody asked about its pip", []Store{python(TrustNotAssessed)}, []Store{python(TrustNo), pip}, []StoreChange{
			{Runtime: "python", Instance: "/usr/bin/python3", Was: TrustNotAssessed, Is: TrustNo},
			{Runtime: "pip", Instance: "/usr/bin/python3", Was: TrustNotAssessed, Is: TrustNo}}},
		{"one python now", []Store{python(TrustNo), pip}, []Store{python(TrustNotAssessed)}, []StoreChange{
			{Runtime: "python", Instance: "/usr/bin/python3", Was: TrustNo, Is: TrustNotAssessed},
			{Runtime: "pip", Instance: "/usr/bin/python3", Was: TrustNo, Is: TrustNotAssessed}}},
		{"the python answered, and pip was installed since", []Store{python(TrustNo)}, []Store{python(TrustNo), pip}, []StoreChange{
			{Runtime: "pip", Instance: "/usr/bin/python3", Is: TrustNo, New: true}}},
	} {
		got := Compare(asReport(Fail, c.was...), asReport(Fail, c.is...))
		if !slices.Equal(got.Stores, c.want) || got.Gained() != 0 || got.Lost() != 0 {
			t.Errorf("%s: %+v, gained %d, lost %d", c.label, got.Stores, got.Gained(), got.Lost())
		}
	}
}

// TestTheSameResultForAnotherReasonIsNotNothing - a firewall opened on the way
// to a server that then refuses is a step forward with the same FAIL. The
// numbers of a verdict are not a reason, and a change that is listed says more
// than the sentence does.
func TestTheSameResultForAnotherReasonIsNotNothing(t *testing.T) {
	saying := func(sentence string, stores ...Store) Report {
		r := asReport(Fail, stores...)
		r.Verdict.Sentence = sentence
		return r
	}
	const silent = "nothing at 2 address(es) answered within 3 s. 1 of 6 diagnostic layers could not be assessed."
	for _, c := range []struct {
		label   string
		was, is Report
		want    bool
	}{
		{"another reason", saying(silent), saying("the server refused the connection. 1 of 6 diagnostic layers could not be assessed."), true},
		{"another count and another wait", saying(silent), saying("nothing at 1 address(es) answered within 950 ms. 2 of 6 diagnostic layers could not be assessed."), false},
		{"a store that changed", saying("without it: git, java", Store{Runtime: "java", Trust: TrustNo}), saying("without it: git", Store{Runtime: "java", Trust: TrustYes}), false},
	} {
		if got := Compare(c.was, c.is); got.Reason != c.want || (c.want && got.Count() != 1) {
			t.Errorf("%s: another reason %v, counted %d, want %v", c.label, got.Reason, got.Count(), c.want)
		}
	}
}

// TestALayerIsAChangeWhenItsStatusIs - and one the earlier report did not
// have is not: there is nothing to say it went from.
func TestALayerIsAChangeWhenItsStatusIs(t *testing.T) {
	was, is := asReport(Fail), asReport(Pass)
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
		"the same one": Compare(sent("aa"), sent("aa")), "none then": Compare(asReport(Pass), sent("aa")), "none now": Compare(sent("aa"), asReport(Pass)),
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
		return asReport(Fail, Store{Runtime: "node", Trust: trust, Command: command})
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
