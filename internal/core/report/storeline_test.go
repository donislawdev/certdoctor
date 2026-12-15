package report

import "testing"

// TestAStoreRowOpensWithWhoItIsAndWhatItAnswered holds the words StoreOpening
// writes for each state of a row's verdict - the words every trust store row
// in a report opens with (ADR160).
func TestAStoreRowOpensWithWhoItIsAndWhatItAnswered(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		trusts  *bool
		anchors string
		want    string
	}{
		{&yes, StoreAnchors(112), `java C:\jdk-25 trusts the presented chain (112 anchors)`},
		{&no, StoreAnchors(91), `java C:\jdk-25 does NOT trust the presented chain (91 anchors)`},
		{nil, "", `java C:\jdk-25 could not be assessed`},
	} {
		store := TrustStore{Runtime: "java", Instance: `C:\jdk-25`, TrustsPresentedChain: c.trusts}
		if got := StoreOpening(store, c.anchors); got != c.want {
			t.Errorf("the row opens %q, want %q", got, c.want)
		}
	}
	// A program that checks no certificate - ADR169 - has its own answer, and
	// the same row without the field is the twin that could not be assessed.
	off := TrustStore{Runtime: "git", Instance: `C:\Git`, VerificationOff: &VerificationOff{Setting: "GIT_SSL_NO_VERIFY"}}
	if got := StoreOpening(off, ""); got != `git C:\Git checks no certificate` {
		t.Errorf("the row of a program that checks nothing opens %q", got)
	}
}

// TestARowIsCutAfterItsOpeningOrNotAtAll is StoreRest on both sides: a sentence
// that opens as StoreOpening opens it gives back what follows, and one that
// does not - more in its brackets, another count, another answer - is not cut.
func TestARowIsCutAfterItsOpeningOrNotAtAll(t *testing.T) {
	yes, no := true, false
	trusting := TrustStore{Runtime: "java", Instance: `C:\jdk-25`, TrustsPresentedChain: &yes, TrustAnchorCount: 112}
	refusing := TrustStore{Runtime: "java", Instance: `C:\jdk-25`, TrustsPresentedChain: &no, TrustAnchorCount: 112}
	unassessed := TrustStore{Runtime: "java", Instance: `C:\jdk-25`}

	for _, c := range []struct {
		name    string
		store   TrustStore
		summary string
		rest    string
		cut     bool
	}{
		{"nothing after the count", trusting, `java C:\jdk-25 trusts the presented chain (112 anchors)`, "", true},
		{"a reason after the count", refusing,
			`java C:\jdk-25 does NOT trust the presented chain (112 anchors) - the store holds nothing`,
			" - the store holds nothing", true},
		{"a reason with no count", unassessed, `java C:\jdk-25 could not be assessed: no time left`, ": no time left", true},
		{"more in the brackets", trusting,
			`java C:\jdk-25 trusts the presented chain (112 anchors, and 1 certificate(s) the Go library could not read)`,
			"", false},
		{"another count", trusting, `java C:\jdk-25 trusts the presented chain (11 anchors)`, "", false},
		{"another answer", refusing, `java C:\jdk-25 does NOT accept the presented chain - it refuses`, "", false},
	} {
		rest, cut := StoreRest(c.store, c.summary)
		if cut != c.cut || (cut && rest != c.rest) {
			t.Errorf("%s: cut %v after %q, want cut %v after %q", c.name, cut, rest, c.cut, c.rest)
		}
	}
}
