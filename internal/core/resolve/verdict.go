package resolve

import (
	"fmt"

	"github.com/donislawdev/certdoctor/internal/core/dnsmsg"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// verdictFor turns a finished walk into the one answer this layer gives.
//
// IT IS SPLIT OUT BECAUSE OF WHEN, NOT BECAUSE OF LENGTH - OBS85 named the
// moment as "the first slice touching this layer, before anything is added to
// it". No remaining slice of M1 touches L1: P4c is a bench, P8 is L2 and P9
// closes the milestone - so that moment was never going to arrive on its own.
// P9 also turns the measured sizes into a ceiling, which would have made 78
// lines the permanent shape of the longest function in this tree.
//
// EVERY LINE BELOW SITS AT THE DEPTH IT SAT AT BEFORE. Half a dozen of them are
// anchors in the mutation register, and an anchor is exact text including its
// indentation.
func (in Input) verdictFor(findings []report.Finding, counted tallies, seen map[report.NoAnswer]int) Result {
	// COUNTED BEFORE ANY VERDICT IS RETURNED, NOT ONLY ON THE WAY OUT THROUGH
	// PASS. It used to be assigned on the last line of this function, so every
	// sentence built on a FAILING walk said nothing about the queries that were
	// never sent - which is the half of a curtailed run a reader most needs.
	counted.notAsked = seen[report.NoAnswerNotAsked]

	refused := seen[report.NoAnswerRefusedByRule]

	// WHAT THE WHOLE WALK FOUND, AND HOW MANY LENSES SAID ANYTHING AT ALL. Both
	// are needed twice below - once by the gate that refuses a verdict from an
	// unfinished walk, and once by the verdict itself - and computing them twice
	// would be two places for one question.
	found := unionOf(findings)
	answered := counted.direct + boolToInt(counted.systemAnswered)

	// A VERDICT AGAINST THIS NAME REQUIRES THAT THIS LAYER FINISHED LOOKING -
	// ADR58. Both classes below say something about the name itself rather than
	// about the difference between the lenses, and neither is safe on a walk that
	// dropped queries of its own: the resolver never asked is exactly the one
	// that might have answered, which is what split horizon looks like.
	//
	// MEASURED, AND THE FIRST FORM OF THIS RULE DID NOT REACH IT. With
	// "--probe-timeout 0.001" two queries went out and timed out while three were
	// never asked, so a gate testing "did anything leave this machine" stayed
	// shut and the layer still reported FAIL with exit 4 - on a machine that
	// resolves the same name in 26 ms. The question is not whether we asked
	// anything, it is whether we asked EVERYTHING.
	//
	// WHAT THIS DOES NOT TOUCH, AND IT IS THE VERDICT THAT HAD TO SURVIVE: a walk
	// that asked every query and got NXDOMAIN from both lenses drops nothing, so
	// it is still agree_none and still FAIL - the .invalid case measured on
	// 2026-08-11, ADR40.
	if aVerdictAboutTheName(counted.divergence, found, answered) && counted.notAsked+refused > 0 {
		return Result{
			Status:   status.Unknown,
			Reason:   status.ReasonForNothingAttempted(counted.notAsked),
			Detail:   in.notFinishedDetail(counted, refused),
			Findings: findings,
		}
	}

	// A VERDICT GOES TO THREE OF THE CLASSES AND THE REST ARE NAMED AND LEFT
	// ALONE. That ratio is the decision, not the count: probe S4 measured the two
	// views disagreeing on five names out of five, so a layer that warned on
	// "they differ" would warn in nearly every run.
	switch counted.divergence {
	case report.DivergenceAgreeNone:
		// BOTH LENSES ANSWERED AND NEITHER FOUND AN ADDRESS, which is D13 read
		// literally - a name that resolves no way at all is a failure. It reached
		// this layer as a pass until it was run against a name under .invalid: two
		// empty sets compare equal, so the comparison called them agreed.
		return Result{Status: status.Fail, Detail: in.divergenceDetail(counted), Findings: findings}
	case report.DivergenceNeitherAnswered:
		// With BOTH lenses silent this stops being unknown and becomes a finding.
		// With one lens it stays unknown, and the test that pins it still passes -
		// there is no divergence to classify when there was nothing to compare.
		return Result{Status: status.Fail, Detail: in.divergenceDetail(counted), Findings: findings}
	case report.DivergenceDisjoint:
		return Result{Status: status.Warn, Detail: in.divergenceDetail(counted), Findings: findings}
	case report.DivergenceAgree, report.DivergenceSuperset, report.DivergenceOneSided, report.DivergenceOverlap:
		// named and left alone, as the comment above this switch says
	}

	// A NAME THAT RESOLVES NOWHERE IS A FAILURE WITH ONE LENS TOO - P2-8.
	//
	// With two lenses this is agree_none and is decided in the switch above,
	// measured against a name under .invalid on 2026-08-11 (ADR40). With one it
	// used to reach the end of this function and come out as PASS, on the
	// strength of somebody having answered - and "answered" there means a
	// resolver saying there is no such name. The lens count is not what makes a
	// name resolve.
	if counted.divergence == "" && counted.truncated == 0 && len(found) == 0 && answered > 0 {
		return Result{Status: status.Fail, Detail: in.oneLensDetail(), Findings: findings}
	}

	if answered == 0 {
		// STILL UNKNOWN RATHER THAN FAIL, AND THAT IS NOT AN OVERSIGHT. This line
		// is reached only with ONE lens: a run holding both, where neither
		// answered, is classified above and left as a verdict before it gets here.
		// D13 does call the two-lens case FAIL, but it says so as one of the named
		// divergence classes, and with a single lens there is nothing to classify -
		// "nobody answered" cannot tell a name that does not resolve from one this
		// lens cannot see.
		return Result{
			Status:   status.Unknown,
			Reason:   reasonForNothingAnswered(seen),
			Detail:   nothingAnsweredDetail(counted, seen[report.NoAnswerNotAsked]),
			Findings: findings,
		}
	}
	counted.notAsked = seen[report.NoAnswerNotAsked]
	return Result{Status: status.Pass, Detail: in.answeredDetail(counted), Findings: findings}
}

// divergenceDetail is the layer's sentence when the comparison itself is the
// finding.
//
// IT NAMES HOW MANY RESOLVERS WENT INTO THE UNION - ADR31 asks for exactly that,
// because "the two views disagree" means something different when the union came
// from one resolver than from three. It names a COUNT and never an address:
// this sentence goes through the same masking as everything else, but a sentence
// built out of counts cannot leak one by being written before somebody thought
// about ADR32.
func (in Input) divergenceDetail(t tallies) string {
	return fmt.Sprintf("%s, comparing what %d resolver(s) told us against what this system resolves the name to",
		t.divergence.Meaning(), len(in.Resolvers))
}

// againstTheName names the two divergence classes whose verdict is about the
// NAME rather than about the difference between the lenses.
//
// THEY ARE LISTED HERE AS WELL AS IN THE SWITCH, and the two lists answer
// different questions: the switch says what each class produces, this says which
// of them may not be produced by a walk that gave up early. Folding one into the
// other would mean the gate had to live inside each case, which is one rule in
// two places - the shape OBS50 keeps measuring.
func againstTheName(d report.Divergence) bool {
	return d == report.DivergenceAgreeNone || d == report.DivergenceNeitherAnswered
}

// aVerdictAboutTheName reports whether the verdict this walk is heading for is
// one about the NAME rather than about the difference between two views.
//
// IT EXISTS BECAUSE ADR58 HAS TO COVER THE SINGLE-LENS VERDICT TOO. Without the
// second clause a run holding one lens could skip half its queries and still
// come out as FAIL against the name - which is the exact inversion ADR58 was
// written to remove, arriving through the door P2-8 opened.
func aVerdictAboutTheName(d report.Divergence, found []string, answered int) bool {
	if againstTheName(d) {
		return true
	}
	return d == "" && len(found) == 0 && answered > 0
}

// oneLensDetail is the sentence for a walk that had one view and found nothing.
//
// IT NAMES WHICH LENS RATHER THAN COUNTING THEM, because the reader's next step
// differs: a machine with no resolver of its own is ordinary and the answer came
// from the platform, while a run without the platform lens is this program
// having been built or wired without it.
func (in Input) oneLensDetail() string {
	lens := "the only view available is the platform's own, because this machine lists no resolver for this program to ask"
	if len(in.Resolvers) > 0 {
		lens = fmt.Sprintf("the only view available is this program's own queries to %d resolver(s), "+
			"because the platform's resolver was not there to ask", len(in.Resolvers))
	}
	return lens + ", and it resolved this name to no address at all"
}

// notFinishedDetail is the sentence for a walk that would have ended in a
// verdict against the name and did not get to ask everything it wanted to.
//
// IT IS NOT nothingAnsweredDetail AND MUST NOT BECOME IT. That one says nobody
// answered, and carries a comment explaining that only a single-lens run can
// reach it. Here some queries may well have been answered - the reason there is
// no verdict is that others never went out at all.
func (in Input) notFinishedDetail(t tallies, refused int) string {
	var why string
	switch {
	case refused == 0:
		why = fmt.Sprintf("%d of %d queries were never asked, because this layer ran out of its own time budget first",
			t.notAsked, t.total)
	case t.notAsked == 0:
		why = fmt.Sprintf("%d of %d queries never went out, because this run's own rule about where it may connect refused them",
			refused, t.total)
	default:
		why = fmt.Sprintf("%d of %d queries were never asked because this layer ran out of its own time budget, and %d more "+
			"were refused by this run's own rule about where it may connect", t.notAsked, t.total, refused)
	}
	return "no address came back for this name, and this layer did not finish looking: " + why +
		" - so this is a limit of this run rather than a finding about the name"
}

// reasonForNothingAnswered picks which of the closed list of reasons describes a
// walk where no resolver produced a response code.
//
// IT EXISTS BECAUSE probe_error USED TO BE THE ANSWER TO ALL OF THEM, and that
// word means "the probe fell over" - ADR33 says so in as many words. A run where
// every resolver stayed silent sends the reader to look at certdoctor, which is
// the one place the answer is not.
//
// TIMEOUT OUTRANKS SKIPPING BECAUSE IT IS THE CAUSE AND SKIPPING IS THE
// CONSEQUENCE. A budget spent waiting is why the later queries were never sent,
// and naming the consequence would point at our arithmetic instead of at the
// resolver that never answered.
//
// WHAT LANDS ON probe_error IS NAMED RATHER THAN LEFT TO BE DISCOVERED. A
// refusal by the allowed set genuinely is our own doing, so it belongs there.
// A transport error - the wire said no - does NOT, and there is no value in the
// closed list that says it. It is the least wrong of six rather than the right
// one, and the list is a public contract that does not grow without the owner.
func reasonForNothingAnswered(seen map[report.NoAnswer]int) status.Reason {
	switch {
	case seen[report.NoAnswerTimeout] > 0:
		return status.ReasonTimeout
	case seen[report.NoAnswerNotAsked] > 0:
		return status.ReasonSkippedBudget
	case seen[report.NoAnswerUnreadableAnswer] > 0:
		return status.ReasonUnparseable
	case seen[report.NoAnswerTransportError] > 0:
		// ADDED WITH THE SEVENTH REASON - ADR39, closing OBS55. This used to fall
		// through to probe_error, which says this program broke, and sent the
		// reader to look at certdoctor while the answer was a cable or a firewall.
		return status.ReasonTransportError
	}
	// WHAT IS LEFT IS OURS AND ONLY OURS: a refusal by our own allowed set. It is
	// the one remaining way to reach this line, and probe_error is the right word
	// for it - the run was stopped by a rule this program applied to itself.
	return status.ReasonProbeError
}

// nothingAnsweredDetail adds the count of queries that never went out.
//
// INVIOLABLE RULE 1 ON THE ONE SENTENCE ANYBODY READS. "No resolver answered" is
// true about the queries that were sent and misleading about the machine when
// three of four were never sent at all. The rows carry not_asked honestly, but
// they are below the fold of a terminal report and the sentence is not.
func nothingAnsweredDetail(t tallies, notAsked int) string {
	// ONE LENS IS THE ONLY WAY TO REACH THIS SENTENCE, and it took the
	// classification to make that true. A run holding both lenses where neither
	// answered is classified neither_answered and ends as a verdict before it
	// gets here - so the branch that used to swap in a two-lens wording was
	// unreachable the moment D13 was implemented, and the coverage gate found it
	// the same hour. That is the fifth piece of defensive code in this tree that
	// defended nothing, and the fifth deleted with its reason rather than kept.
	said := nothingAnswered
	if notAsked == 0 {
		return said
	}
	return fmt.Sprintf("%s. %d of %d queries were not asked, because this layer ran out of its budget first",
		said, notAsked, t.total)
}

// unusable names the port this layer was not given, or returns empty.
//
// Each of these is a defect on OUR side rather than anything about the machine
// being diagnosed, so each ends the walk before a single query goes out - and
// each says which port was missing, because "L1 could not run" without a reason
// is the shape of silence this whole program is built against.
func (in Input) unusable() string {
	switch {
	case in.Exchange == nil:
		return noExchange
	case in.QueryID == nil:
		return noQueryID
	case in.Now == nil:
		return noClock
	}
	return ""
}

// noResolverDetail explains an empty resolver list, and the two causes are not
// the same fact.
//
// A machine that genuinely lists none is a finding about that machine. An
// enumeration that FAILED is a gap in what we could read, and reporting it as
// the former would state, confidently, that somebody has no DNS configured.
func (in Input) noResolverDetail() string {
	if in.ResolversError != nil {
		return fmt.Sprintf("the resolvers this machine uses could not be read, so there was nobody to ask: %v",
			in.ResolversError)
	}
	return noResolvers
}

// answeredDetail is the layer's one line when it established something.
//
// IT COUNTS RESOLVERS AND NAMES NONE OF THEM, and that is not brevity. A
// resolver address is masked under --redact (ADR32) and this sentence goes
// through the same masking as everything else - but a sentence built from counts
// cannot leak one by being written before somebody thought about it.
// It also names queries that never went out, for the same reason the sentence
// above does: a walk that asked half of what it planned and says only what came
// back is a partial result wearing the shape of a complete one.
func (in Input) answeredDetail(t tallies) string {
	// "asked 0 resolver(s) for 2 record type(s)" is arithmetic rather than a
	// sentence, and it is what a machine with an empty resolv.conf produced. The
	// direct view having nobody to ask is a fact worth saying in words, because
	// it is half of the answer on exactly the machine where the other half comes
	// from the platform.
	said := "this machine lists no resolver of its own to ask"
	if len(in.Resolvers) > 0 {
		said = fmt.Sprintf("asked %d resolver(s) for %d record type(s) and got %d answer(s)",
			len(in.Resolvers), len(dnsmsg.AllTypes), t.direct)
	}
	if t.notAsked > 0 {
		said += fmt.Sprintf(", and %d query(ies) were not asked within the budget", t.notAsked)
	}
	// WHICH LENSES WERE USED IS PART OF THE ANSWER, NOT A FOOTNOTE. A report
	// holding one view reads exactly like a report holding two unless it says so,
	// and D3 asks for both - so a run with only ours has to admit it in the same
	// sentence that carries the good news.
	switch {
	case !t.systemAsked:
		said += ", with our own view only"
	case t.systemAnswered:
		said += ", and the system view answered"
	default:
		said += ", and the system view did not answer"
	}
	// The class goes in the sentence as well as in the field, because the two
	// classes that are not a verdict are still the interesting half of the
	// answer - "one view saw an address the other did not" is what somebody came
	// here to read, and a reader of the terminal report never sees the field.
	if t.divergence != "" {
		said += fmt.Sprintf(", and %s", t.divergence.Meaning())
	}
	// AND A COMPARISON THAT WAS NOT MADE IS SAID OUT LOUD - R-3, inviolable rule
	// 1. A run whose answers did not fit reads exactly like a run whose views
	// agreed, unless the sentence carrying the good news admits which question
	// was left unanswered.
	if t.truncated > 0 {
		said += fmt.Sprintf(", and %d answer(s) did not fit, so the two views were not compared", t.truncated)
	}
	return said
}
