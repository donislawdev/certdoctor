package resolve

import "github.com/donislawdev/certdoctor/internal/core/report"

// classify says which of the named classes describes the difference between the
// two views - D13, compared over the UNION of the direct answers (ADR31).
//
// THE UNION IS NOT AN APPROXIMATION, IT IS A CHOICE WITH A PRICE. The direct
// view produces one answer per resolver and record type, and classifying each
// against the system view separately would produce several classes in one run -
// a result no single status can carry. Union is the only fold that does not
// require picking a "main" resolver, and picking one would be a silent judgement
// about whose answer counts. The price: a resolver disagreeing with its
// neighbours vanishes into the union and is visible only in its own row.
//
// COMPARISON IS BY SET, NOT BY ORDER. Resolvers rotate the order they hand
// addresses back - the acceptance suite already caught that once, reporting a
// working load balancer as a defect in our output.
// THE QUESTION IS "DID THIS LENS FIND AN ADDRESS", NOT "DID A REPLY ARRIVE", AND
// GETTING THAT WRONG COST THREE DEFECTS OF ONE FAMILY - ADR42. A reply is not a
// resolution: NXDOMAIN, NODATA and SERVFAIL all arrive promptly and carry no
// address at all. Classifying on arrival produced, in turn, a name under .invalid
// reported as agreement (ADR40), a lens with addresses against a lens with an
// empty answer reported as superset (OBS57), and a SERVFAIL reported as one lens
// having resolved the name when neither had (OBS60).
//
// WHETHER A REPLY ARRIVED STILL MATTERS, in exactly one place: it separates "both
// said there is no such name" from "nobody said anything". Those send a reader to
// two different places - a typo, or a cable - which is the whole of ADR40 and is
// kept.
func classify(direct, system []string, directAnswered, systemAnswered bool) report.Divergence {
	inDirect := setOf(direct)
	inSystem := setOf(system)

	switch {
	case len(inDirect) == 0 && len(inSystem) == 0:
		// Neither lens found an address. The name resolves no way at all, and the
		// only remaining question is whether anybody answered to say so.
		if !directAnswered && !systemAnswered {
			return report.DivergenceNeitherAnswered
		}
		return report.DivergenceAgreeNone
	case len(inDirect) == 0 || len(inSystem) == 0:
		// One lens resolved the name and the other did not - which is what the
		// class says, and now it is true. It used to be reached only when a lens
		// stayed silent, so a lens answering "no such name" beside a lens holding
		// addresses came out as superset instead.
		return report.DivergenceOneSided
	}

	shared, onlyDirect, onlySystem := 0, 0, 0
	for address := range inDirect {
		if inSystem[address] {
			shared++
		} else {
			onlyDirect++
		}
	}
	for address := range inSystem {
		if !inDirect[address] {
			onlySystem++
		}
	}

	switch {
	case onlyDirect == 0 && onlySystem == 0:
		return report.DivergenceAgree
	case shared == 0:
		return report.DivergenceDisjoint
	case onlyDirect == 0 || onlySystem == 0:
		return report.DivergenceSuperset
	}
	// D13 NAMES FIVE CLASSES AND THIS IS A SIXTH SHAPE: both views answered,
	// they share an address, and each has one the other lacks. It is not
	// disjoint - they agree on something - and calling it that would raise a
	// warning about split horizon DNS on the ordinary behaviour of a load
	// balancer handing out rotating subsets, which is the exact failure D13 was
	// written to avoid. It is not a superset either, in either direction.
	return report.DivergenceOverlap
}

// setOf is comparison by membership rather than by position, because resolvers
// rotate the order they answer in and that order is not a fact about the name.
func setOf(addresses []string) map[string]bool {
	out := make(map[string]bool, len(addresses))
	for _, address := range addresses {
		out[address] = true
	}
	return out
}

// tallies is what one walk counted. It exists so the sentence builders take one
// argument instead of four numbers whose order nobody can check at the call site.
type tallies struct {
	total          int
	direct         int
	notAsked       int
	systemAsked    bool
	systemAnswered bool
	// divergence is empty when there was no second lens to compare against.
	divergence report.Divergence
	// truncated is how many direct answers did not fit - R-3. A short list is a
	// SUBSET of the truth, so a comparison built on it can invent a difference
	// that is not there.
	truncated int
}

// unionOf folds every direct answer into one set of addresses - ADR31.
//
// IT SKIPS THE SYSTEM ROW BY CONSTRUCTION, because it is called before that row
// is appended. Reading the view field instead would work today and would break
// silently the day a third row kind appears.
// addressesOf is every address any lens returned, deduplicated, in the order
// first seen.
//
// It is the same fold as unionOf and is called on the WHOLE set of findings
// rather than on the direct ones alone: the classification compares one lens
// against the other, while the next layer needs everywhere this name might send
// a connection.
func addressesOf(findings []report.Finding) []string {
	if findings == nil {
		// Nil in, nil out - a layer that never looked has not established that
		// there are no addresses, and ADR20 keeps those two apart everywhere else
		// in this program.
		return nil
	}
	return unionOf(findings)
}

func unionOf(direct []report.Finding) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, finding := range direct {
		for _, address := range finding.NameResolution.Addresses {
			if !seen[address] {
				seen[address] = true
				out = append(out, address)
			}
		}
	}
	return out
}

// tally counts one row as an answer or as a reason for not having one.
//
// "NO REASON" IS THE SAME FACT AS "A RESPONSE CODE" AND THAT IS ENFORCED, not
// assumed: the finding contract refuses a direct row carrying neither and refuses
// one carrying both. The system view never carries a code at all, so asking
// about the reason is the only question that fits both lenses.
func tally(finding report.Finding, seen map[report.NoAnswer]int) int {
	if finding.NameResolution.NoAnswer == "" {
		return 1
	}
	seen[finding.NameResolution.NoAnswer]++
	return 0
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
