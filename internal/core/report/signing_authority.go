package report

import (
	"fmt"
	// strings is here to ask whether a signing authority accuses somebody of
	// intercepting their traffic while naming no product - the one mistake
	// inviolable rule 21 calls harm rather than a defect. The other question it
	// answers, about a fix's placeholders, is asked in remediation.go.
	"strings"
	// unicode and unicode/utf8 answer one question: where a word ends. Asked of
	// the byte instead of the rune, that question named a product inside somebody
	// else's accented name - measured, and the direction of that mistake is the
	// one rule 21 calls harm.
	"unicode"
	"unicode/utf8"
)

// SigningAuthority says who signed the leaf and how widely this machine holds
// that signer. ONE PER RUN, because the question is about the machine.
//
// WHAT IT IS FOR. The commonest failure this product exists to explain is one
// tool accepting a name and another refusing it on the same machine at the same
// moment. That happens when the signer is present in some stores here and not in
// others, and this is the row that says so in one line, with the evidence
// somebody would paste into a ticket.
//
// WHAT IT DELIBERATELY DOES NOT SAY. It never concludes that traffic is being
// intercepted. Measured on the bench 2026-08-19: a middlebox re-signing traffic
// and an honest internal server under a company's own certificate authority
// produce identical values in every field here, and the structural difference
// that remained - an incomplete chain - disappeared as soon as the middlebox was
// given an intermediate to sign with. Accusing on these fields would accuse
// scenario S-3, which is an ordinary corporate machine working as intended.
type SigningAuthority struct {
	// Issuer is the distinguished name of whoever signed the leaf. Required:
	// RFC 5280 section 4.1.2.4 forbids an empty issuer, so an empty one here
	// means a broken certificate or a defect of ours - the same asymmetry
	// Certificate carries.
	//
	// IT IS EVIDENCE AND NOT A TEST. Nothing in this program branches on the
	// text of it, and O11 is why: recognising interception by an issuer's name
	// would mean every appliance nobody has heard of goes unnoticed.
	Issuer string
	// LeafFingerprint is the SHA-256 of the leaf, so the claim above can be
	// checked by somebody else with their own tools. Required, and not redacted
	// - it is the evidence the reader came for, like every other fingerprint
	// here.
	LeafFingerprint string
	// HeldBy is the measurement: how many of the stores that could be assessed
	// hold an anchor closing this chain.
	HeldBy AnchorHolding
	// TrustingStores and RefusingStores name the stores on each side, so that
	// "some of them" is never left as an adjective. NEITHER IS EVER NIL and an
	// empty slice is an answer - the same shape SelectedBy and DNSNames have.
	//
	// THEY CARRY INSTANCE NAMES, WHICH ARE OFTEN PATHS, so they go through
	// redaction like every other borrowed string.
	TrustingStores []string
	RefusingStores []string
	// Caveat is the one sentence saying what this measurement does NOT settle,
	// and it is required on every holding rather than only on the awkward one.
	//
	// IT IS HOW INVIOLABLE RULE 21 TRAVELS. That rule asks for the heuristic to
	// be named as a heuristic IN THE REPORT, and a hedge that lives only in the
	// terminal renderer is a hedge the --json consumer never sees - the same
	// parity rule 12 states for every other finding. It is our own prose, names
	// nobody, and is therefore never redacted.
	Caveat string
	// Inspection is set ONLY when the issuer's name matched a product this
	// program carries a source for, and nil is the ordinary answer.
	//
	// IT IS THE ONE THING THAT MAKES AN ACCUSATION SAYABLE. Everything else in
	// this body is a count, and ADR53 measured why a count can never be enough:
	// an intercepting middlebox and an honest internal authority produce
	// identical values in every other field. Without a name, the report states
	// the measurement and names both readings. With one, it may say what is
	// happening - and breach below refuses the words in every other case.
	Inspection *Inspection
}

// Inspection names the product whose certificate this appears to be.
//
// IT IS A CLAIM ABOUT A NAME, NEVER ABOUT A NETWORK, and the distinction is the
// whole of it. Nothing was measured about anybody's traffic to produce this: the
// issuer of the leaf carries a name, and that name matched an entry in a list
// this program keeps with a source beside every line. An organisation is free to
// call its own authority anything at all, which is why the fingerprint travels
// beside this and why the caveat says what the match rests on.
//
// IT IS OUR OWN PROSE AND IS NEVER REDACTED. The product name came from our
// list rather than off the wire, and it names no host, account or network.
type Inspection struct {
	// Product is the name as this program spells it, from the list. Required.
	Product string
	// MatchedAttribute is which attribute of the issuer's distinguished name
	// carried the name - "CN" or "O". Required.
	//
	// IT IS EVIDENCE RATHER THAN BOOKKEEPING. A reader checking this claim needs
	// to know where to look, and "the common name says so" and "the organisation
	// says so" are different strengths of the same claim. It is not a second
	// spelling of anything: the value itself is already in Issuer, and repeating
	// the value here would be one fact in two places.
	MatchedAttribute string
}

// AccusingWords are the words a reader takes as a finding of fact about their
// own network rather than as a description of a certificate.
//
// THE LIST LIVES HERE, ONCE, AND EVERY OTHER PLACE READS IT. It was written in
// three places before this - the layer's own test, the bench script, and nowhere
// that could enforce it - which is the shape OBS50 has measured four times in
// this tree. The contract is the right home because it is the only one of the
// three that can REFUSE, rather than notice afterwards.
//
// "INSPECTION" IS DELIBERATELY NOT ON IT. The careful sentence this program
// prints when it cannot tell situations apart says "TLS inspection looks
// exactly like this, so does an organisation's own certificate authority and so
// does a public authority", and naming every reading is the opposite of an
// accusation. These four words
// have no such use: each of them, on its own, tells somebody their traffic is
// being read.
var AccusingWords = []string{"intercept", "mitm", "eavesdrop", "man in the middle"}

// ContainsWord reports whether want appears inside value as whole words,
// ignoring case.
//
// WHOLE WORDS RATHER THAN A SUBSTRING, AND BOTH CALLERS LEARNED IT THE SAME WAY.
// The accusation rule below reads a sentence for the words above, and the
// inspection list one layer up reads an issuer for a product name. Measured the
// day both were written: "mitmproxy" CONTAINS "mitm", so a substring search made
// the file listing that product accuse somebody, and the same search would tell
// an organisation called Fortinetworks that it is running an appliance. The
// first is embarrassing and the second is the harm inviolable rule 21 names.
//
// IT LIVES HERE BECAUSE BOTH CALLERS CAN REACH IT AND NEITHER OWNS IT. A copy in
// each is the shape OBS50 has measured four times in this tree - and the copy
// that quietly stopped agreeing would be the one deciding whether a sentence is
// an accusation.
//
// A WORD BOUNDARY IS "NOT A LETTER AND NOT A DIGIT", asked of the RUNE rather
// than of the byte - and that distinction was a defect until it was measured.
// A distinguished name is somebody else's UTF-8, and while the boundary counted
// bytes every non-ASCII letter looked like a separator: measured 2026-09-02,
// "CN=Cisco Umbrellae Ltd" spelled with an accented e was NAMED as the product,
// and so were "zmitmproxy" and "mitmproxya" with accented letters. Each is the
// false positive inviolable rule 21 calls harm, arriving through an encoding
// detail rather than through the rule anybody had written down.
func ContainsWord(value, want string) bool {
	lowerValue, lowerWant := strings.ToLower(value), strings.ToLower(want)
	if lowerWant == "" {
		return false
	}
	for from := 0; from <= len(lowerValue)-len(lowerWant); {
		at := strings.Index(lowerValue[from:], lowerWant)
		if at < 0 {
			return false
		}
		start := from + at
		if boundedBefore(lowerValue, start) && boundedAfter(lowerValue, start+len(lowerWant)) {
			return true
		}
		from = start + 1
	}
	return false
}

// ContainsWordStem reports whether want appears at the START of a word inside
// value, ignoring case - so a match may carry a suffix.
//
// IT IS A SECOND RULE RATHER THAN A LOOSER ONE, AND THE CANARY IS WHAT FORCED
// THE SPLIT. The two callers need opposite things and both needs are real:
//
//	accusation   "intercept" MUST match "intercepted", "intercepting",
//	             "interception" - a rule that missed those would refuse nothing
//	             anybody would actually write, while looking strict.
//	product name "Fortinet" MUST NOT match "Fortinetworks" - an organisation
//	             running its own authority under a name that merely begins the
//	             same way is precisely who inviolable rule 21 protects.
//
// One rule cannot do both: allowing a suffix is what the first needs and exactly
// what the second forbids. Measured while writing this, by the canary on the
// accusation guard, which reported one violation where the fixture plants two.
func ContainsWordStem(value, want string) bool {
	lowerValue, lowerWant := strings.ToLower(value), strings.ToLower(want)
	if lowerWant == "" {
		return false
	}
	for from := 0; from <= len(lowerValue)-len(lowerWant); {
		at := strings.Index(lowerValue[from:], lowerWant)
		if at < 0 {
			return false
		}
		start := from + at
		if boundedBefore(lowerValue, start) {
			return true
		}
		from = start + 1
	}
	return false
}

// boundedBefore reports whether the rune ending at this byte index is a word
// boundary. An index at or before the start of the string is one, which is how a
// match at the beginning is accepted.
func boundedBefore(value string, index int) bool {
	if index <= 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(value[:index])
	return !wordRune(r)
}

// boundedAfter is the same question at the other end of a match.
func boundedAfter(value string, index int) bool {
	if index >= len(value) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(value[index:])
	return !wordRune(r)
}

// wordRune says what counts as part of a word.
//
// LETTERS AND DIGITS IN ANY SCRIPT, not just the ASCII ones. RuneError is
// treated as part of a word as well, so a name carrying bytes that are not valid
// UTF-8 fails CLOSED - it produces no match rather than a match made across
// rubbish, which is the direction that costs a sentence instead of an
// accusation.
func wordRune(r rune) bool {
	return r == utf8.RuneError || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// AnchorHolding is how widely this machine holds the signer of a chain.
//
// THE LIST IS CLOSED AND EVERY VALUE IS A COUNT RATHER THAN A CONCLUSION. This
// is the same discipline CipherSuite follows by carrying the IANA number with
// the name beside it: what came off the machine is one thing, what it might mean
// is another, and a consumer that branches on the first cannot be broken by us
// changing our mind about the second.
type AnchorHolding string

const (
	// HeldByAllStores - every store that could be assessed holds an anchor for
	// this chain. The ordinary answer for a public certificate authority, and
	// the ordinary answer on a healthy machine.
	HeldByAllStores AnchorHolding = "all_stores"
	// HeldBySomeStores - some hold it and some do not, which is why one tool
	// works here and another does not.
	//
	// THIS IS THE INTERESTING VALUE AND IT IS STILL NOT AN ACCUSATION. It says
	// the signer is present on this machine and did not arrive with every
	// runtime, which is true of an inspection appliance and equally true of a
	// company's own certificate authority.
	HeldBySomeStores AnchorHolding = "some_stores"
	// HeldByNoStores - no store that could be assessed holds it, which tells the
	// reader this is not a per-runtime problem.
	//
	// IT SPEAKS FOR THE STORES ASSESSED AND NO OTHERS - ADR114. A browser on
	// Linux reads its own store, which this program does not, so "a browser
	// would refuse it too" was a claim about something nobody measured.
	HeldByNoStores AnchorHolding = "no_stores"
)

var anchorHoldingMeanings = map[AnchorHolding]string{
	HeldByAllStores:  "every trust store that could be assessed holds an anchor for this chain",
	HeldBySomeStores: "some stores here hold an anchor for this chain and others do not",
	HeldByNoStores:   "no trust store that could be assessed holds an anchor for this chain",
}

// Valid reports whether this is one of the declared holdings.
func (h AnchorHolding) Valid() bool {
	_, known := anchorHoldingMeanings[h]
	return known
}

// Meaning is the one line the schema publishes for this value.
func (h AnchorHolding) Meaning() string { return anchorHoldingMeanings[h] }

// String is the wire spelling.
func (h AnchorHolding) String() string { return string(h) }

// AllAnchorHoldings lists every holding exactly once, in declaration order.
var AllAnchorHoldings = []AnchorHolding{HeldByAllStores, HeldBySomeStores, HeldByNoStores}

// breach refuses the states in which the counted answer and the named stores
// would be telling two different stories.
//
// THE THREE CROSS-CHECKS ARE THE POINT OF THIS FUNCTION. A holding is a summary
// of two lists, so a holding that disagrees with its own lists is either a
// counting mistake of ours or an accusation assembled by hand somewhere it
// should not have been. The guard on the file keeps the judgement in one place
// and this keeps the shape honest wherever it arrives from.
func (a *SigningAuthority) breach(summary string) string {
	switch {
	case a.Issuer == "":
		return "names no issuer, and RFC 5280 section 4.1.2.4 forbids a certificate with an empty one"
	case a.LeafFingerprint == "":
		return "carries no fingerprint, so the claim it makes could not be checked against anybody else's tools"
	case !a.HeldBy.Valid():
		return fmt.Sprintf("says the signer is held by %q, which is outside the registry", a.HeldBy)
	case a.TrustingStores == nil:
		return "leaves the trusting stores unset, and an empty list is an answer while a missing one is not"
	case a.RefusingStores == nil:
		return "leaves the refusing stores unset, and an empty list is an answer while a missing one is not"
	case a.Caveat == "":
		return "carries no caveat, and a claim of this sort travels with what it does not settle or it does not travel"
	}

	// AFTER THE FIELD CHECKS, so that the issuer is known to be present when the
	// next rule takes it back out again.
	if broken := a.accusation(summary); broken != "" {
		return broken
	}

	switch a.HeldBy {
	case HeldByAllStores:
		if len(a.TrustingStores) == 0 || len(a.RefusingStores) > 0 {
			return "says every store holds the signer while naming a store that refused it"
		}
	case HeldBySomeStores:
		if len(a.TrustingStores) == 0 || len(a.RefusingStores) == 0 {
			return "says some stores hold the signer and some do not, and does not name both sides"
		}
	case HeldByNoStores:
		if len(a.TrustingStores) > 0 || len(a.RefusingStores) == 0 {
			return "says no store holds the signer while naming a store that does"
		}
	}
	return ""
}

// accusation refuses the one shape inviolable rule 21 calls harm: telling
// somebody their traffic is being read, on facts that cannot support it.
//
// THE RULE IS STRUCTURAL RATHER THAN LEXICAL, AND THAT IS WHY IT CAN BE
// CHECKED. It does not try to judge whether a sentence sounds like an
// accusation - it says that the four words in AccusingWords may appear ONLY
// when a name from the inspection list is attached, and that a name may only be
// attached when it is complete enough to be checked. Measured 2026-08-19 and
// recorded in ADR53: every other field in this body has the same value for an
// intercepting middlebox and for an honest internal authority, so the presence
// of a name is the only thing that separates the two.
//
// IT SEARCHES THE SUMMARY AND THE CAVEAT TOGETHER, because a reader meets them
// together and a hedge is not a place to smuggle a claim into.
//
// THE ISSUER IS TAKEN OUT BEFORE THE SEARCH, AND WITHOUT THAT THIS RULE WOULD
// BE A TRAP RATHER THAN A GUARD. The summary quotes the issuer, which is the
// evidence inviolable rule 21 REQUIRES beside any claim of this sort - and an
// issuer is somebody else's text. A certificate signed by an authority whose
// name happens to contain one of these words would then break this contract,
// which degrades the whole layer: ADR66 kept that rule and wrote down its price,
// "a second, unknown trigger will take the layer again". This would have been
// that second trigger, planted deliberately. The bench learned the same lesson on
// its first run, OBS74: quoting CN=mitmproxy as evidence read as an accusation.
//
// Masking does not disturb this. The summary and the issuer go through ONE
// Redaction keyed by the real name, so a masked issuer is the same pseudonym in
// both, and removing one still removes it from the other.
func (a *SigningAuthority) accusation(summary string) string {
	if a.Inspection != nil {
		switch {
		case a.Inspection.Product == "":
			return "names an inspection product with no name, so the one fact that would make the sentence sayable is missing"
		case a.Inspection.MatchedAttribute == "":
			return "names an inspection product without saying which part of the issuer carried the name, " +
				"and a claim of this sort travels with what it rests on or it does not travel"
		}
		return ""
	}
	said := strings.ReplaceAll(strings.ToLower(summary), strings.ToLower(a.Issuer), " ") + " " + a.Caveat
	for _, word := range AccusingWords {
		if ContainsWordStem(said, word) {
			return fmt.Sprintf("says %q while naming no inspection product, and every other field here "+
				"has the same value for a middlebox and for an organisation's own authority", word)
		}
	}
	return ""
}
