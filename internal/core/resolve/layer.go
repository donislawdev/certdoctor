package resolve

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/dnsmsg"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Exchange sends one query to one resolver and hands back what came home.
//
// IT TAKES AND RETURNS BYTES, AND THE LAYER NEVER HOLDS A SOCKET. That is not
// tidiness: a socket has to be closed on every path out, including the ones
// where something already went wrong, and the count of those paths is where a
// leak hides. Keeping the whole lifetime inside one adapter puts the leak test
// in one place too - docs/22 section 6a.
//
// It is declared HERE rather than imported from the adapter that implements it,
// because the core may not name a type from internal/adapter - the layer guard
// refuses that import by name. The plumbing arrives from cmd, the same way the
// environment reaches L0.
type Exchange func(ctx context.Context, resolver string, query []byte) ([]byte, error)

// The three failures a caller of Exchange has to be able to tell apart.
//
// THEY ARE SENTINELS HERE AND NOT TYPES FROM THE ADAPTER, for the same reason
// Exchange is declared here: the refusal this layer cares about is produced by
// dial.Guarded, which lives one floor up and cannot be named from the core. The
// adapter maps its own errors onto these three, so the decision "which reason
// does the report show" is made where the report is built.
//
// ANYTHING ELSE IS A TRANSPORT ERROR, and that is the deliberate default. A
// failure we did not anticipate is reported as one that happened on the wire
// rather than silently as something we understood.
var (
	// ErrRefused - the allowed set refused this address, so nothing was sent.
	// It is a fact about US and must never be shown as a network failure.
	ErrRefused = errors.New("this resolver is not in the set of places this run may connect to")
	// ErrTimeout - the query went out and nothing came back in time.
	//
	// SILENCE IS NOT SERVFAIL, and this project has the measurement: a forward
	// to an unroutable address produces nothing at all, where a broken upstream
	// produces a response code. Two facts, two places to go and look.
	ErrTimeout = errors.New("nothing came back before the deadline")
)

// Input is everything one walk of L1 was handed.
//
// EVERY FIELD IS A PORT OR A VALUE, and nothing here reaches the machine. That
// is what lets the awkward cases - a resolver that answers for A and not AAAA, a
// budget that runs out half way - be tested without owning a machine that has
// them.
type Input struct {
	// Name is the host to resolve, RAW.
	//
	// IT IS NOT run.Options.Target AND THE DIFFERENCE IS THE WHOLE POINT. That
	// field carries the target AFTER masking, so a layer fed from it would spend
	// the run under --redact resolving the literal name [host-1]. The entry point
	// hands the real host over separately, and a test pins that it does.
	Name string
	// Resolvers are the addresses to ask, in the order the machine lists them.
	//
	// ORDER IS CONFIGURATION, NOT PREFERENCE, and it is preserved for that
	// reason: a resolver library tries them in this order, so a report that
	// reordered them would describe a machine that does not exist.
	//
	// They arrive already enumerated rather than being read here, because the
	// masking has to know them BEFORE the walk starts - a pseudonym is issued
	// once per report and the redaction is built at the entry point (ADR32).
	Resolvers []string
	// ResolversFrom says how the list was obtained, or is empty when the
	// enumeration itself failed. It goes straight into the layer's own sentence.
	ResolversFrom string
	// ResolversError is what went wrong while enumerating, or nil.
	//
	// IT IS A VALUE AND NOT A PANIC OR AN EARLY RETURN AT THE ENTRY POINT,
	// because "this machine has no resolver we could find" is a diagnosis and
	// belongs in the report as one - inviolable rule 15, degrade with a reason.
	ResolversError error

	// Exchange is how a query reaches a resolver. A nil one refuses everything,
	// the same direction dial.Guarded and file.Guarded chose: a forgotten port
	// must read as a program that cannot ask, never as one with no restrictions.
	Exchange Exchange
	// QueryID picks the identifier of one query.
	//
	// IT IS A PORT BECAUSE THE CORE HAS NO SOURCE OF RANDOMNESS, and the value
	// matters: an unpredictable identifier is the only thing that makes an
	// off-path answer detectable at all. A nil one is a defect on our side and
	// the layer says so rather than sending a predictable zero.
	QueryID func() uint16
	// Now is the clock, taken as a port so the budget arithmetic is testable
	// without waiting for real time to pass.
	Now func() time.Time
	// System asks the platform the same question, and is the second of the two
	// lenses D3 requires.
	//
	// A NIL ONE IS NOT A DEFECT AND DOES NOT STOP THE WALK, unlike the ports
	// above. The direct view establishes something on its own, so a run without
	// the system lens is a narrower answer rather than no answer - and the report
	// says which of the two it is holding rather than leaving the reader to count
	// lenses.
	System SystemLookup
	// Sources is what this machine records about WHERE it looks a name up, as
	// opposed to which server it asks.
	//
	// IT IS THE SECOND HALF OF WHAT ADR28 PROMISED. A derived answer has to say
	// what it was derived FROM, and the hosts line is the part that explains the
	// disagreement D13 measured on localhost: the platform may look in the hosts
	// file and our own view never does, under any configuration. The zero value
	// says nothing was declared, which is a fact rather than a gap.
	Sources NameSources
	// SourcesError is what went wrong while reading that, or nil.
	//
	// IT IS A VALUE FOR THE SAME REASON ResolversError IS, and this field exists
	// because dropping it hid a real defect for the length of one measurement:
	// the reader was never wired at all, and the layer reported "this machine
	// records no order of its own" about a machine whose file says files dns.
	// "Nothing was declared" and "we could not read what was declared" are two
	// facts, and the second one is about US.
	SourcesError error
	// PerQuery is the longest one query may take. It is capped by whatever is
	// left of the layer's own deadline, never the other way round.
	PerQuery time.Duration
}

// SystemLookup asks the platform to resolve a name the way any other program on
// this machine would.
//
// IT TAKES NO RESOLVER AND RETURNS NO RESPONSE CODE, and neither is an
// oversight. The platform resolves a name and does not say which server answered
// it, which record type it asked for, or what the reply's code was - so the
// finding contract refuses a system row carrying any of the three. Those are the
// three most useful columns of a row, which makes them the three a plausible
// mistake fills in, and a filled-in row reads like a measurement.
type SystemLookup func(ctx context.Context, name string) SystemAnswer

// SystemAnswer is what the platform said, plus the one fact only the adapter can
// establish.
type SystemAnswer struct {
	// Addresses are what the name resolved to, in the order the platform gave
	// them.
	Addresses []string
	// ViaPlatform says the question went through the platform's own resolver
	// rather than the one built into this binary.
	//
	// ADR28: THE ADAPTER DECIDES THIS AT RUN TIME AND THE CORE ONLY TRANSLATES.
	// It is not a fact about the operating system or about how this was built -
	// probe S10 measured a cgo-enabled binary on glibc going through Go's own
	// resolver anyway - it is a fact about what happened during THIS query. The
	// core turns it into detected or derived and asks nothing else.
	ViaPlatform bool
	// NoAnswer says why there is no answer, and is empty when there is one.
	NoAnswer report.NoAnswer
}

// Result is what L1 established, before anything has been masked.
type Result struct {
	Status status.Status
	Reason status.Reason
	Detail string
	// Findings is one entry per answer - per resolver and per record type.
	//
	// Nil means this layer did not look and an empty slice means it looked and
	// found nothing, and the two are kept apart deliberately - ADR20.
	Findings []report.Finding
	// Addresses is every address this name resolved to, through EITHER lens,
	// deduplicated and in the order they were first seen.
	//
	// IT EXISTS FOR THE NEXT LAYER RATHER THAN FOR THE REPORT, and it is the first
	// thing in this program that one layer hands to another. L3 opens a connection
	// per address, and the addresses only exist once this layer has run - unlike
	// everything else a layer needs, which the entry point can assemble before the
	// walk starts.
	//
	// IT IS A FIELD AND NOT SOMETHING READ BACK OUT OF Findings, deliberately.
	// Digging it out of the findings would mean the code doing the digging has to
	// understand what a name_resolution body is, and the one place that carries
	// findings between layers - the orchestrator - deliberately does not look
	// inside them. It carries them and nothing else.
	//
	// BOTH LENSES, because the user's connection can land on any of them: what our
	// own query saw and what the platform would hand a runtime are both addresses
	// somebody's next TCP connection might go to. The classification of how those
	// two differ is a separate question, already answered above.
	Addresses []string
	// GivenAsAddress is true when the target was an address rather than a name,
	// so nothing was resolved and Addresses holds that address as it was given -
	// ADR62. It goes to L3 beside the addresses, because "this name resolved to"
	// is untrue about an address nobody resolved - ADR162. This layer is the one
	// place that tells an address from a name, and the next layer asks it rather
	// than parsing the target a second time.
	GivenAsAddress bool
}

// unlimited is what limitFor answers when nothing caps one query at all.
//
// ZERO CANNOT CARRY THIS MEANING, AND THAT COLLISION IS THE WHOLE REASON THIS
// CONSTANT EXISTS. Zero at the call site means "no time is left, do not ask",
// while zero in PerQuery means the caller asked for NO LIMIT - two opposite
// meanings riding on one value. MEASURED, NOT REASONED: with --timeout 0 and
// --probe-timeout 0, both documented as "zero means no limit", this layer asked
// nothing and reported that neither view answered - a FAIL about somebody's DNS
// on a machine where the name resolves in milliseconds. OBS62.
//
// The convention is borrowed rather than invented: run.remaining already answers
// a negative duration for "this run has no overall budget".
const unlimited time.Duration = -1

// Sentences for the cases where the layer establishes nothing. They are
// constants so that the same wording cannot drift between here and a test.
const (
	noExchange      = "no way to send a query was supplied, so nothing about name resolution was established"
	noQueryID       = "no source of query identifiers was supplied, and a predictable identifier would make an off-path answer undetectable"
	noClock         = "no clock was supplied, so the time each answer took could not be established"
	noResolvers     = "this machine lists no DNS resolver we could find, so there was nobody to ask"
	nothingAnswered = "no resolver answered, and with only our own view there is no way to tell a name that does not resolve from one this view cannot see"
	// targetIsAnAddress is not a failure and not a gap: this layer ran, looked at
	// what it was asked about, and there was nothing in it to resolve.
	targetIsAnAddress = "the target was given as an address rather than a name, so there was nothing to resolve - the address itself is passed on to the layers below"
)

// Ask walks every resolver and every record type once, and reports what came
// back.
//
// THE ADDRESSES ARE COLLECTED HERE, ON EVERY PATH OUT, AND THAT IS WHY THIS
// WRAPPER EXISTS. The walk below returns from seven places, and a field filled in
// at each of them is a field somebody forgets at the eighth - which would hand
// the next layer an empty list and make a machine with working DNS look like one
// with nothing to connect to. One place cannot forget.
func Ask(ctx context.Context, in Input) Result {
	result := in.walk(ctx)
	// THE ADDRESSES ARE THE UNION OF WHAT THE ROWS CARRY, UNLESS THE WALK
	// ESTABLISHED THEM WITHOUT ANY ROWS AT ALL.
	//
	// There is exactly one such case and it is the reason for this condition: a
	// target given as an address has nothing to resolve, so there is no row to
	// fold, and the address still has to reach the layers below. Recomputing
	// unconditionally threw it away - measured, and the run then refused to
	// connect to the address the user had typed.
	if result.Addresses == nil {
		result.Addresses = addressesOf(result.Findings)
	}
	return result
}

// walk is the layer itself. Ask wraps it so that everything it returns passes
// through one place on the way out.
//
// WHAT IT DELIBERATELY DOES NOT DO YET: compare views. This is the direct view
// alone - our own queries to named resolvers - and the system view arrives in the
// next slice together with the divergence classification from D13. The report
// says so in a note rather than leaving the reader to notice one lens missing.
func (in Input) walk(ctx context.Context) Result {
	if broken := in.unusable(); broken != "" {
		return Result{Status: status.Unknown, Reason: status.ReasonProbeError, Detail: broken}
	}

	// A TARGET GIVEN AS AN ADDRESS HAS NOTHING TO RESOLVE, AND ASKING ANYWAY
	// PRODUCED A REPORT ABOUT A MACHINE THAT WAS FINE.
	//
	// Measured on this binary: "certdoctor https://1.1.1.1" sent four queries
	// about the literal 1.1.1.1, collected four NXDOMAIN rows, and classified the
	// two views as disagreeing - because the platform hands a literal straight
	// back while a resolver quite correctly says no such name. Everything in that
	// paragraph is this program asking the wrong question and reporting the
	// answer as news.
	//
	// THE ADDRESS STILL CROSSES THE SEAM, and that is the half that is easy to
	// leave out. L3 dials what this layer hands on, and the allowed set is
	// widened from the same list - so a layer that answered "nothing to resolve"
	// and passed nothing on would have this run refuse to connect to the very
	// address the user typed, by its own guard, and call it a diagnosis.
	//
	// IT IS NORMALISED BY netip RATHER THAN PASSED THROUGH. The set compares
	// strings and the dialler builds its own from this one, so both sides have to
	// start from the same spelling - the lesson ADR34 paid for with resolvers.
	if address, err := netip.ParseAddr(in.Name); err == nil {
		return Result{
			Status:         status.Unknown,
			Reason:         status.ReasonNothingToCheck,
			Detail:         targetIsAnAddress,
			Addresses:      []string{address.String()},
			GivenAsAddress: true,
		}
	}
	// A MACHINE THAT LISTS NO RESOLVER CAN STILL RESOLVE NAMES, and that is not a
	// theory - S11 measured it. With an empty resolv.conf the platform asks
	// loopback, and a container whose local resolver answered had this layer
	// report there was nobody to ask. So "nothing to check" now needs BOTH lenses
	// to be missing, not just our own list.
	if len(in.Resolvers) == 0 && in.System == nil {
		return Result{Status: status.Unknown, Reason: status.ReasonNothingToCheck, Detail: in.noResolverDetail()}
	}

	counted := tallies{total: len(in.Resolvers) * len(dnsmsg.AllTypes)}
	if in.System != nil {
		// THE SYSTEM VIEW COUNTS AS A QUERY IN THE BUDGET ARITHMETIC. Leaving it
		// out would hand it whatever the direct view left over, which is the same
		// starvation ADR36 was written to remove, arriving from the other side.
		counted.total++
	}

	seen := map[report.NoAnswer]int{}
	findings, sent := in.askEveryResolver(ctx, &counted, seen)

	// THE SYSTEM VIEW GOES LAST AND THE ORDER IS FIXED RATHER THAN CONVENIENT.
	// Whichever lens goes second asks a resolver whose cache the first one just
	// warmed, so its timing is flattering and means nothing. D13 part 2 forbids
	// putting the two views' times side by side for exactly this reason - probe
	// S4 was measured the wrong way round and its numbers could not be quoted. A
	// fixed order at least keeps the bias in one direction and written down.
	if in.System != nil {
		counted.systemAsked = true
		finding := in.askSystem(ctx, counted.total-sent)
		counted.systemAnswered = tally(finding, seen) == 1
		// THE CLASSIFICATION IS WRITTEN ONTO THIS ROW AND NOWHERE ELSE - ADR37.
		// There is one comparison per run and many direct rows, and this is the
		// row that completes it: it arrives after the union of the direct answers
		// exists, which is what ADR31 asks to compare against.
		// A CLASS IS A STATEMENT ABOUT TWO VIEWS, AND THERE ARE NOT ALWAYS TWO.
		//
		// A machine with an empty resolv.conf still resolves names, through the
		// platform - S11 measured it - so this layer runs with one lens and used
		// to classify anyway, against a direct view that had never asked anybody.
		// The row then said "comparing what 0 resolver(s) told us against what
		// this system resolves the name to", and agree_none - "both views
		// answered and neither found an address" - went into the document about a
		// run that held one view. The verdict below is reached without a class
		// instead, which is what the single-lens path already does when the
		// missing lens is the other one.
		// AND NOT FROM AN ANSWER WE KNOW IS SHORT - R-3. The TC bit says the
		// resolver had more to say than fitted, so comparing what arrived against
		// the other view can report a split horizon that is really a packet that
		// did not fit. The rows keep their addresses and keep saying they may be
		// short: what stops is the comparison, exactly as it stops when there is
		// only one view to compare - ADR65.
		if len(in.Resolvers) > 0 && counted.truncated == 0 {
			counted.divergence = classify(unionOf(findings), finding.NameResolution.Addresses,
				counted.direct > 0, counted.systemAnswered)
			finding.NameResolution.Divergence = counted.divergence
		}
		findings = append(findings, finding)
	}

	return in.verdictFor(findings, counted, seen)
}

// askEveryResolver puts the same question to every resolver this machine names,
// for every record type, and counts what came back.
//
// IT IS THE DIRECT LENS AND NOTHING ELSE. The system lens is asked separately
// and deliberately second - see the comment at that call site - and no verdict
// is reached here, because a verdict needs both lenses to have finished.
//
// THE TALLIES ARE WRITTEN THROUGH A POINTER RATHER THAN RETURNED, so that the
// counting lines are the same lines they were before this function existed.
// Several of them are the target of a mutation entry, and an entry anchors on
// exact text at an exact indentation - OBS50 is what happens when one rule ends
// up spelled two ways, and this is the cheaper end of the same care.
func (in Input) askEveryResolver(ctx context.Context, counted *tallies, seen map[report.NoAnswer]int) ([]report.Finding, int) {
	findings := make([]report.Finding, 0, counted.total)
	sent := 0
	for _, resolver := range in.Resolvers {
		for _, recordType := range dnsmsg.AllTypes {
			finding, cutShort := in.askOne(ctx, resolver, recordType, counted.total-sent)
			if cutShort {
				counted.truncated++
			}
			sent++
			counted.direct += tally(finding, seen)
			findings = append(findings, finding)
		}
	}
	return findings, sent
}

// askSystem asks the platform once, inside its own share of the budget.
func (in Input) askSystem(ctx context.Context, queriesLeft int) report.Finding {
	remaining := in.limitFor(ctx, queriesLeft)
	if remaining == 0 {
		return in.systemFinding(SystemAnswer{NoAnswer: report.NoAnswerNotAsked}, 0)
	}

	// An unlimited query gets no deadline of its own rather than one of zero -
	// OBS62, and the constant carries the measurement.
	queryCtx := ctx
	if remaining > 0 {
		limited, cancel := context.WithTimeout(ctx, remaining)
		defer cancel()
		queryCtx = limited
	}

	started := in.Now()
	answer := in.System(queryCtx, in.Name)
	return in.systemFinding(answer, in.Now().Sub(started))
}

// systemFinding turns the platform's answer into the one row this view produces.
//
// THE THREE MOST USEFUL COLUMNS ARE LEFT EMPTY ON PURPOSE and the finding
// contract refuses them here: which resolver answered, which record type was
// asked for, and what the response code was. The platform reports none of the
// three, so filling any of them in would be inventing a measurement.
func (in Input) systemFinding(a SystemAnswer, elapsed time.Duration) report.Finding {
	// ADR28 AND ADR23 MEET HERE. The adapter reports whether the question went
	// through the platform's resolver, and that single fact - not the operating
	// system, not how this was built - decides whether the row is something we
	// observed or something our own resolver produced in the platform's place.
	source := report.SourceDerived
	if a.ViaPlatform {
		source = report.SourceDetected
	}
	return report.Finding{
		Kind:    report.FindingNameResolution,
		Summary: systemSummaryOf(in.Name, a, source, in.Sources, in.SourcesError),
		Source:  source,
		NameResolution: &report.NameResolution{
			Name:       in.Name,
			View:       report.ViewSystem,
			Addresses:  a.Addresses,
			NoAnswer:   a.NoAnswer,
			DurationMS: elapsed.Milliseconds(),
		},
	}
}

// sourcesNote says what a DERIVED answer was derived from - ADR28.
//
// IT IS ONLY ADDED WHEN THE ANSWER IS DERIVED, and that is the whole point: when
// the platform did the work itself, its own order of name sources is what it
// used and nothing here needs explaining. When OUR resolver stood in for it, the
// interesting question is whether the thing it stood in for would have looked
// somewhere we never look - and the hosts file is exactly that place. Probe S10
// measured it: change that line to "hosts: dns" and an entry in the hosts file
// stops resolving.
func sourcesNote(source report.Source, sources NameSources, failed error) string {
	if source != report.SourceDerived {
		return ""
	}
	switch {
	case failed != nil:
		return ", and where this system looks names up could not be read, so this row does not say"
	case !sources.Declared:
		return ", and this system records no order of its own for name sources, so that order is the platform default"
	case sources.ConsultsHostsFile():
		return ", which looks in the hosts file as well as in DNS - our own view never does, under any configuration"
	default:
		return ", which does not look in the hosts file, so neither view does"
	}
}

// systemSummaryOf says which resolver actually did the work, because that is the
// difference between a measurement and a reconstruction.
func systemSummaryOf(name string, a SystemAnswer, source report.Source, sources NameSources, failed error) string {
	how := "through the resolver this platform uses"
	if source == report.SourceDerived {
		how = "through the resolver built into this program, because the platform's own was not used"
	}
	if a.NoAnswer != "" {
		return fmt.Sprintf("the system view got no answer for %s %s: %s", name, how, a.NoAnswer.Meaning())
	}
	how += sourcesNote(source, sources, failed)
	if len(a.Addresses) == 0 {
		return fmt.Sprintf("the system view found no address for %s %s", name, how)
	}
	// AN ANSWER WITH NO ADDRESS IS NOT A RESOLUTION, AND SAYING "resolved it to 0
	// address(es)" IS THE SAME WORD USED UNTRUTHFULLY - OBS59. It is the last
	// trace of the family ADR40 and ADR42 closed one floor up: the layer's own
	// sentence stopped claiming this, while the row underneath it still did.
	// Smaller harm, because the row carries an empty address list beside it and
	// the layer above says FAIL - but a reader quoting one line into a ticket
	// quotes this one.

	return fmt.Sprintf("the system view resolved %s to %d address(es) %s", name, len(a.Addresses), how)
}

// askOne sends a single query and turns whatever happened into one finding.
//
// IT ALWAYS PRODUCES A ROW. A query that was refused, timed out or was never
// asked at all is still a row saying so - inviolable rule 1 - because a report
// with fewer rows reads as a machine with fewer resolvers rather than as a run
// that did less than it promised.
// queriesLeft counts this query and every one after it, so the share it is given
// shrinks as the walk goes on and grows again whenever somebody answers early.
// IT ALSO SAYS WHETHER THE ANSWER WAS CUT SHORT - R-3. The TC bit means the
// resolver had more to say than fitted, so the addresses in this row are a
// SUBSET of the truth. The row has always said so in words; what the layer used
// to do with them was compare them against the other view as though they were
// complete.
func (in Input) askOne(ctx context.Context, resolver string, recordType dnsmsg.Type, queriesLeft int) (report.Finding, bool) {
	remaining := in.limitFor(ctx, queriesLeft)
	if remaining == 0 {
		return in.finding(resolver, recordType, answer{noAnswer: report.NoAnswerNotAsked}), false
	}

	// THE IDENTIFIER IS KEPT AND CHECKED AGAINST THE REPLY, and the first version
	// of this function did not keep it - it built the query with a fresh one and
	// then parsed with a literal zero. Every real answer would have come back as
	// unreadable, and on a machine where DNS works that reads as DNS being broken.
	// Comparing it is also the whole reason the identifier is unpredictable: it is
	// what makes an answer from somewhere else detectable.
	id := in.QueryID()
	query, err := dnsmsg.Query(id, in.Name, recordType)
	if err != nil {
		// The name cannot be put on the wire at all. It is a fact about what the
		// user typed, not about their network, and it is the same for every
		// resolver - which the row says by carrying the reason rather than a
		// response code somebody could read as coming from this resolver.
		//
		// THIS IS NO LONGER REACHABLE FROM A TYPED URL - ADR82. The entry point
		// asks dnsmsg.EncodableName about the wire spelling and refuses the run,
		// because the wording below is wrong in a way the reason cannot fix:
		// unreadable_answer renders as "a reply arrived and could not be read as
		// an answer to this question", and measured on the binary that sentence
		// named this machine's own resolver by address for a query that never
		// left and a reply that never came.
		//
		// It stays as a defence against OUR defect, which is the one trigger
		// left: a record type outside the two this program supplies itself. If
		// it ever fires the sentence will still be wrong, and fixing that means
		// a SIXTH NoAnswer value - a closed public list, load-bearing change 3 -
		// which is not worth spending on a branch only our own bug can reach.
		return in.finding(resolver, recordType, answer{noAnswer: report.NoAnswerUnreadableAnswer}), false
	}

	queryCtx := ctx
	if remaining > 0 {
		limited, cancel := context.WithTimeout(ctx, remaining)
		defer cancel()
		queryCtx = limited
	}

	started := in.Now()
	reply, err := in.Exchange(queryCtx, resolver, query)
	elapsed := in.Now().Sub(started)

	if err != nil {
		return in.finding(resolver, recordType, answer{noAnswer: reasonFor(err), elapsed: elapsed}), false
	}
	message, err := dnsmsg.Parse(reply, id, in.Name, recordType)
	if err != nil {
		return in.finding(resolver, recordType, answer{
			noAnswer: report.NoAnswerUnreadableAnswer,
			stray:    errors.Is(err, dnsmsg.ErrNotOurs),
			elapsed:  elapsed,
		}), false
	}
	return in.finding(resolver, recordType, answer{
		code:      message.ResponseCode,
		truncated: message.Truncated,
		addresses: message.Addresses,
		elapsed:   elapsed,
	}), message.Truncated
}

// limitFor is how long one query may take: the shorter of its own limit and its
// SHARE of whatever is left of the layer's deadline.
//
// THE SHARE IS THE POINT, AND IT REPLACED AN ARITHMETIC THAT WAS MEASURABLY
// WRONG - OBS53, ADR36. This used to hand each query everything that was left,
// which is only a cap when PerQuery is smaller than the layer budget. The entry
// point derives both from the same switch, so it never was: one silent resolver
// took 10008 ms of a ten second budget, three of four queries came back
// not_asked, and the layer reported "no resolver answered" about a machine whose
// second resolver answers in milliseconds.
//
// DIVIDING WHAT IS LEFT, RATHER THAN THE WHOLE BUDGET, IS WHAT MAKES THIS CHEAP.
// A query that answered in 30 ms hands the rest of its share back to the queries
// after it, so a healthy machine is not slowed down by arithmetic meant for a
// broken one. A fixed split would punish the fast machine to protect the slow.
//
// THE PRICE IS NAMED RATHER THAN HIDDEN: a slow but working resolver can now be
// cut off where it used to finish. That is the better half of the trade, because
// the alternative is letting one resolver answer on behalf of the whole layer.
func (in Input) limitFor(ctx context.Context, queriesLeft int) time.Duration {
	deadline, set := ctx.Deadline()
	if !set {
		// No layer deadline at all: there is nothing to divide, and the query's
		// own limit is the only thing left - unless there is not one either, and
		// then nothing caps this query at all.
		//
		// THE COMMENT THAT STOOD HERE SAID THE CALLER "asked for no limit and got
		// one, which is what it asked for", AND IT WAS FALSE. It answered zero,
		// which every call site reads as "no time left, do not ask" - so the run
		// that switched both budgets off asked nothing at all. OBS62.
		if in.PerQuery > 0 {
			return in.PerQuery
		}
		return unlimited
	}
	left := deadline.Sub(in.Now())
	if left <= 0 {
		return 0
	}
	share := left
	if queriesLeft > 1 {
		share = left / time.Duration(queriesLeft)
	}
	if in.PerQuery > 0 && in.PerQuery < share {
		return in.PerQuery
	}
	return share
}

// reasonFor maps an exchange failure onto the closed list of reasons.
//
// The default is transport error rather than anything more specific, because a
// failure nobody anticipated is better reported as having happened on the wire
// than as one we recognised and did not.
func reasonFor(err error) report.NoAnswer {
	switch {
	case errors.Is(err, ErrRefused):
		return report.NoAnswerRefusedByRule
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return report.NoAnswerTimeout
	}
	return report.NoAnswerTransportError
}

// answer is what one exchange produced, before it becomes a finding.
type answer struct {
	code      string
	noAnswer  report.NoAnswer
	truncated bool
	// stray says the reply was readable and answered a DIFFERENT question - R-4.
	// dnsmsg.ErrNotOurs exists to tell that apart from a malformed packet, and
	// its only consumer used to flatten the two into one sentence. They send a
	// reader to two different places: a broken resolver, or an answer from
	// somewhere else on the wire. There is no field for it in the schema and this
	// does not add one - the difference lives in the sentence, which is where a
	// reader meets it.
	stray     bool
	addresses []string
	elapsed   time.Duration
}

// finding wraps one answer into the shape the report holds.
//
// The direct view is always detected and never derived - it is our own
// measurement, and the finding contract refuses the other combination rather
// than trusting anybody to remember (ADR23).
func (in Input) finding(resolver string, recordType dnsmsg.Type, a answer) report.Finding {
	return report.Finding{
		Kind:    report.FindingNameResolution,
		Summary: summaryOf(in.Name, resolver, recordType, a),
		Source:  report.SourceDetected,
		NameResolution: &report.NameResolution{
			Name:         in.Name,
			View:         report.ViewDirect,
			Resolver:     resolver,
			QueryType:    recordType.String(),
			ResponseCode: a.code,
			NoAnswer:     a.noAnswer,
			Addresses:    a.addresses,
			// Whole milliseconds, and deliberately coarse - D13 forbids putting
			// two answers' times side by side, and a unit that cannot express the
			// difference between two warm cache hits does not invite it.
			DurationMS: a.elapsed.Milliseconds(),
		},
	}
}

// summaryOf is the sentence every surface renders without knowing the kind.
//
// THE RESPONSE CODE LIVES HERE AND NOT IN A COLUMN, and that is what keeps the
// three output surfaces at parity by default. A SERVFAIL visible only in a
// column this renderer happens to print would be invisible in markdown the day
// that renderer exists.
func summaryOf(name, resolver string, recordType dnsmsg.Type, a answer) string {
	if a.noAnswer != "" {
		said := a.noAnswer.Meaning()
		if a.stray {
			// R-4. The sentinel was introduced deliberately and then read by
			// nobody, so this reply came out as "unreadable" - which points at a
			// broken resolver when what happened is that something else on the
			// wire answered.
			said = "a readable reply arrived answering a different question than the one this program asked, " +
				"so it was not taken as this resolver's answer"
		}
		return fmt.Sprintf("%s gave no answer for %s %s: %s", resolver, name, recordType, said)
	}
	summary := fmt.Sprintf("%s answered %s for %s %s", resolver, a.code, name, recordType)
	if a.truncated {
		// REPORTED, NEVER SWALLOWED. The alternative to saying this is handing
		// back a shortened list of addresses that looks complete, which is a
		// confident wrong answer about somebody's DNS.
		summary += " (truncated, so this list may be short)"
	}
	return summary
}
