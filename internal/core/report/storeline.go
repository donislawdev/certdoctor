package report

import (
	"fmt"
	"strings"
)

// HOW A TRUST STORE ROW'S SENTENCE OPENS LIVES IN THE CONTRACT PACKAGE BECAUSE
// TWO SIDES READ IT - ADR160, the shape of NotSetSummary. The trust layer opens
// every row it judges with StoreOpening, and the pages for people cut a row's
// sentence after the same opening to set the rows of one runtime that say the
// same thing under one heading.
//
// THE CUT IS REBUILT FROM FIELDS THE MACHINE READABLE DOCUMENT CARRIES, and
// that is why it is a cut and not a field of its own. A report written again
// with --from - which is how the window saves a page - has only what --json
// kept, so a part of the sentence held beside it outside --json would group the
// rows of a run and not the rows of the same report written again.

// The answers a trust store row gives, one per state of TrustsPresentedChain,
// and one for a program that asks no store at all - ADR169.
const (
	storeTrusts      = "trusts the presented chain"
	storeRefuses     = "does NOT trust the presented chain"
	storeNotAssessed = "could not be assessed"
	storeUnchecked   = "checks no certificate"
)

// StoreAnswer is the words a row answers with for its verdict, nil included.
func StoreAnswer(store TrustStore) string {
	switch {
	case store.VerificationOff != nil:
		return storeUnchecked
	case store.TrustsPresentedChain == nil:
		return storeNotAssessed
	case *store.TrustsPresentedChain:
		return storeTrusts
	}
	return storeRefuses
}

// StoreAnchors is the anchor count as a row gives it in brackets after its
// answer.
func StoreAnchors(count int) string { return fmt.Sprintf("%d anchors", count) }

// StoreOpening is how a row's sentence opens: the runtime and the instance, the
// answer, and anchors in brackets when anchors is not empty.
func StoreOpening(store TrustStore, anchors string) string {
	opening := store.Runtime + " " + store.Instance + " " + StoreAnswer(store)
	if anchors != "" {
		opening += " (" + anchors + ")"
	}
	return opening
}

// StoreRest is what a row's sentence says after its opening, and false when the
// sentence does not open the way StoreOpening opens a row with these fields.
//
// A ROW THAT ANSWERED IS CUT AFTER ITS COUNT, and the count is the plain one. A
// row whose brackets say more - the certificates of a store the Go library could
// not read, ADR128, a count --json does not carry - is not cut at all, on a run
// and on a report written again alike. A row worded some other way, one that
// could not be asked or a runtime refusing what its store accepted, is not cut
// either. Every row not cut keeps its own sentence whole.
func StoreRest(store TrustStore, summary string) (string, bool) {
	anchors := ""
	if store.TrustsPresentedChain != nil {
		anchors = StoreAnchors(store.TrustAnchorCount)
	}
	return strings.CutPrefix(summary, StoreOpening(store, anchors))
}
