package trust

import (
	"errors"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// javaRow is one Java store as its probe writes it, before this layer judges
// anything that needs the whole matrix.
func javaRow(trusts *bool) report.TrustStore {
	store := report.TrustStore{
		Runtime:              "java",
		Instance:             `C:\Program Files\OpenJDK\jdk-25`,
		StoreForm:            report.StoreFile,
		StorePath:            `C:\Program Files\OpenJDK\jdk-25\lib\security\cacerts`,
		TrustsPresentedChain: trusts,
		TrustAnchorCount:     113,
		SelectedBy:           []string{},
	}
	switch {
	case trusts == nil:
		store.TrustAnchorCount = 0
		store.NotAssessed = "this layer had no time left to ask, so this store was never read"
	case !*trusts:
		store.TrustFailure = report.UnknownAuthority
	}
	return store
}

// TestEveryRowThisLayerJudgesIsCutWhereThePagesCutIt holds the two sides of
// ADR160 to one opening: every sentence this layer writes for a store that it
// judged, or that took a store's answer, opens with report.StoreOpening, so the
// pages for people can set the rows of one runtime that say the same thing under
// one heading. A sentence reworded here without that opening would quietly stop
// being grouped, and nothing else would notice.
//
// THE ROWS THAT MUST NOT BE CUT ARE THE CANARY. A cut that took any sentence
// would pass every case above them, and the page would then print a heading
// over a sentence it had cut in the wrong place.
func TestEveryRowThisLayerJudgesIsCutWhereThePagesCutIt(t *testing.T) {
	unreadable := javaRow(yes(true))
	unreadable.UnreadableCount = 1
	detailed := javaRow(yes(false))
	detailed.TrustFailure = report.NonconformingCertificate
	detailed.RefusalDetail = "CN=Example Intermediate has no authority key identifier"

	cut := []struct {
		name string
		row  row
		rest string
	}{
		{"a store that trusts", row{store: javaRow(yes(true))}, ""},
		{"a store that refuses", row{store: javaRow(yes(false))},
			" - the store holds no certificate that signed what the server sent"},
		{"a refusal with its detail", row{store: detailed},
			" - CN=Example Intermediate has no authority key identifier"},
		{"a store that could not be assessed", row{store: javaRow(nil)},
			": this layer had no time left to ask, so this store was never read"},
		{"a command this program would not write",
			row{store: javaRow(yes(false)), summary: summaryOf(javaRow(yes(false))) + " - the command was withheld"},
			" - the store holds no certificate that signed what the server sent - the command was withheld"},
		{"a runtime that takes the store's trust",
			settleDeferred([]row{{store: platformRow(report.InstanceCurrentUser, yes(true))}, {store: waitingCurl()}}, false)[1],
			" - it judges by system-store CurrentUser, and " + schannelChecksOnline},
		{"a runtime that takes the store's refusal",
			settleDeferred([]row{{store: platformRow(report.InstanceCurrentUser, yes(false))}, {store: waitingCurl()}}, false)[1],
			" - it judges by system-store CurrentUser, which refuses it, because the store holds no certificate " +
				"that signed what the server sent"},
		{"a runtime whose store could not be assessed",
			settleDeferred([]row{{store: platformRow(report.InstanceCurrentUser, nil)}, {store: waitingCurl()}}, false)[1],
			": it judges by system-store CurrentUser, which could not be assessed"},
	}
	for _, c := range cut {
		t.Run(c.name, func(t *testing.T) {
			finding := c.row.finding()
			rest, ok := report.StoreRest(*finding.TrustStore, finding.Summary)
			if !ok {
				t.Fatalf("the sentence %q does not open the way the pages cut it", finding.Summary)
			}
			if rest != c.rest {
				t.Errorf("after its opening the sentence says %q, wanted %q", rest, c.rest)
			}
		})
	}

	kept := []struct {
		name string
		row  row
	}{
		// ADR128: the brackets say more than the count, and the count of what
		// could not be read is not in --json, so a report written again could not
		// cut it where the run did.
		{"a store holding certificates the Go library could not read", row{store: unreadable}},
		{"a runtime refusing what its store accepts",
			settleDeferred([]row{{store: platformRow(report.InstanceCurrentUser, yes(true))}, {store: refusingCurl()}}, false)[1]},
		{"a probe that could not be asked", unaskable(Descriptor{Runtime: "java", ID: "java"}, errors.New("it fell over"))},
	}
	for _, c := range kept {
		t.Run(c.name, func(t *testing.T) {
			finding := c.row.finding()
			if rest, ok := report.StoreRest(*finding.TrustStore, finding.Summary); ok {
				t.Errorf("the sentence %q was cut, leaving %q - it has to stay whole", finding.Summary, rest)
			}
		})
	}
}
