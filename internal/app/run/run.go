// Package run walks the diagnostic layers once and assembles the report.
//
// It takes its ports as parameters - the clock, the layer functions, the
// metadata - and writes to no channel of its own. Nothing here prints, and
// nothing here reads an environment variable or a file. That is what makes a
// run reproducible from what the caller passed in.
//
// WHY THIS IS SEQUENTIAL, AND WHY THE CONCURRENCY GUARD'S ALLOWLIST IS STILL
// EMPTY. certdoctor is concurrent by nature and this walk will not stay
// single-threaded: thirteen probes, each starting a subprocess, will not fit in
// a sixty second budget one after another. But the parallelism does not belong
// at this level. L1 hands addresses to L3 and L3 hands a connection to L4, so
// the layers are a pipeline, and the fan-out lives inside a layer - one branch
// per address, one per probe. Putting this file on the allowlist today would
// take the guard off it permanently and buy a wait group around work that
// finishes in microseconds.
//
// What makes the later change an addition rather than a rewrite is one rule
// followed from the first line: results are assembled BY IDENTIFIER, in the
// order the registry declares, never in the order the work finished.
package run

import (
	"context"
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Answer is what one layer hands back.
//
// It deliberately carries no identifier. The orchestrator attaches that from
// the registry, so a layer cannot report itself as a different layer and no
// check is needed to catch it doing so.
type Answer struct {
	Status status.Status
	Reason status.Reason
	Detail string
	// Findings is what the layer established about this machine, RAW.
	//
	// A layer never masks its own output - ADR18. It hands back what it found
	// and this package takes the credentials out afterwards, once, in order.
	// A layer that reached for the masking package would be two goroutines away
	// from writing to the same unsynchronised map, and a racing map in Go kills
	// the process with no report at all.
	//
	// Nil and empty say different things and the layer chooses which. Nil means
	// this layer did not look. A slice of length zero means it looked and there
	// was nothing.
	Findings []report.Finding
	// Notes are what the layer was asked to do and did not, RAW like the
	// findings, and without a layer: the identifier is attached here, for the
	// reason resultOf gives.
	Notes []report.Note
}

// Layer walks one diagnostic layer.
//
// It is synchronous by contract. It receives a context carrying a deadline, it
// does its work, and it returns. It must not start a goroutine and it must not
// outlive the call - a subprocess surviving the run is a leak the user finds in
// their task manager.
type Layer func(ctx context.Context) Answer

// Layers is the behaviour of every declared layer, keyed by identifier.
//
// A map rather than a slice on purpose: the order of the report comes from the
// registry and from nowhere else, so this collection cannot decide it. A layer
// missing from the map is a loud failure rather than a row that quietly does
// not appear.
type Layers map[layer.ID]Layer

// Options is everything one walk needs.
type Options struct {
	Tool      report.Tool
	Target    string
	Platform  report.Platform
	Privilege report.PrivilegeLevel

	// Redaction takes the credentials out of everything the layers produced.
	//
	// IT LIVES HERE AND NOT IN A LAYER - ADR18. One instance per report, because
	// a pseudonym has to mean the same machine everywhere in it, and it is used
	// on the assembly path only: a Redaction holds unsynchronised maps, and the
	// fan-out this program is heading for lives INSIDE a layer, so two branches
	// calling it would race on a map. That is a fatal error in Go, not a wrong
	// value, and recover cannot catch it.
	//
	// Nil is allowed and means the floor: credentials are removed, names are
	// not. A forgotten assignment therefore masks less, never nothing.
	Redaction *redact.Redaction

	// Budget limits the whole walk. Zero or less means no limit, which is what
	// the flag documents.
	Budget time.Duration
	// LayerBudget limits one layer. It is capped by whatever is left of Budget,
	// because a layer allowed ten seconds inside a run with two seconds left
	// would spend the run's time and report a timeout of its own.
	LayerBudget time.Duration

	// Now is the clock, taken as a port so the budget is testable without
	// waiting for real time to pass.
	Now func() time.Time

	// Layers holds one function per declared layer.
	Layers Layers

	// Notes are the shortfalls the caller already knows about, before the walk
	// starts - an option accepted that does nothing, a field it could not
	// determine. The walk appends its own.
	Notes []report.Note
}

// Execute walks every declared layer in report order and returns the assembled
// report.
//
// It returns an error only for a defect on our side or for a cancelled run.
// Neither produces a report, because a partial report is indistinguishable from
// a complete one once it is in a file.
func Execute(ctx context.Context, o Options) (report.Report, error) {
	if o.Now == nil {
		return report.Report{}, fmt.Errorf("no clock was supplied to the run")
	}
	if o.Redaction == nil {
		o.Redaction = redact.New(redact.Credentials)
	}

	started := o.Now()
	results := make([]report.LayerResult, 0, len(layer.All))
	notes := append([]report.Note{}, o.Notes...)
	exceeded := false

	for _, id := range layer.All {
		walk, declared := o.Layers[id]
		if !declared {
			return report.Report{}, fmt.Errorf("layer %s has no function - every declared layer needs a row", id)
		}
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}

		remaining := o.remaining(started)
		if o.Budget > 0 && remaining <= 0 {
			exceeded = true
			results = append(results, budgetSkipResult(id))
			notes = append(notes, budgetSkipNote(id))
			continue
		}
		result, admitted := o.walkOne(ctx, id, walk, remaining)
		results = append(results, result)
		notes = append(notes, admitted...)
		// A LAYER THAT RAN AND GAVE UP HALFWAY SAYS SO IN THE NOTES, not only in
		// its own row - ADR58, inviolable rule 1.
		//
		// THE FLAG ABOVE IS NOT THE PLACE FOR THIS, AND THAT IS THE WHOLE REASON
		// THIS NOTE EXISTS. run.BudgetExceeded says the RUN ran out of its overall
		// time, which is a different fact with a different consequence, and
		// widening it to cover a layer spending its own budget would make a
		// documented field mean two things. So the flag keeps its meaning and the
		// silence is broken here instead.
		//
		// The wholly skipped layer above has its own note already, and this branch
		// cannot double it: that path never reaches walkOne.
		if result.Reason == status.ReasonSkippedBudget {
			notes = append(notes, report.Note{
				Kind:   report.NoteSkipped,
				Layer:  id,
				Reason: status.ReasonSkippedBudget,
				Detail: "this layer ran out of its own time budget partway through and did not finish asking, " +
					"so what it reports is what it managed rather than what there is",
			})
		}
	}

	// MASKED HERE, ONCE, AFTER EVERY LAYER HAS ANSWERED. This is the whole of
	// ADR18 in one line: probes hand back raw evidence and this is the only
	// place that takes credentials out of it. Doing it per layer would put the
	// masking package inside the code that is going to become concurrent.
	//
	// AND EVERYTHING FROM HERE ON IS OUTSIDE --timeout, WHICH IS WORTH SAYING
	// WHERE THE FIRST STEP OF IT IS. The context above bounds the LAYER WALK.
	// Masking, assembly, the report's own validation, encoding, the schema check
	// and writing the bytes all happen afterwards, with no deadline and nothing
	// able to interrupt them - a reader of "--timeout 60" has every right to
	// assume otherwise.
	//
	// IT IS NAMED RATHER THAN FIXED, AND THE REASON IS MEASURED. The external
	// review of 2026-09-02 called this dangerous because masking cost grows with
	// the number of sensitive names and the list was unbounded. The list is
	// bounded since 2026-09-04 - see resolve.MaxNameservers - and the cost is
	// linear rather than quadratic in it: 14.4 microseconds per masked string at
	// two names, 1.25 milliseconds at 1025, recorded in the redact package's own
	// benchmark. At the handful of names this program can now hold, the whole of
	// this phase is well under a millisecond, so a deadline here would guard
	// nothing and would add a way for a finished run to produce no report.
	o.mask(results, notes)

	return o.assemble(started, results, notes, exceeded), nil
}

// remaining is how much of the overall budget is left, or a negative duration
// meaning "unlimited" when no budget was set.
func (o Options) remaining(started time.Time) time.Duration {
	if o.Budget <= 0 {
		return -1
	}
	return o.Budget - o.Now().Sub(started)
}

// walkOne runs one layer under the tighter of the two deadlines.
//
// The tighter one matters: a layer allowed ten seconds inside a run with two
// seconds left would spend the run's remaining time and then report a timeout
// of its own, which reads as a slow machine rather than as a budget we set.
func (o Options) walkOne(ctx context.Context, id layer.ID, walk Layer, remaining time.Duration) (report.LayerResult, []report.Note) {
	limit := effectiveLimit(o.LayerBudget, remaining)
	if limit <= 0 {
		return resultOf(id, walk(ctx))
	}

	layerCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return resultOf(id, walk(layerCtx))
}

// effectiveLimit picks the deadline one layer actually gets.
//
// A negative remaining means the run has no overall budget. A limit of zero or
// less means no deadline at all, which is what both budgets being switched off
// produces. Everything else takes the smaller of the two.
//
// It is a separate function because it is the whole of the budget arithmetic,
// and arithmetic tested through a real clock is arithmetic tested loosely.
func effectiveLimit(layerBudget, remaining time.Duration) time.Duration {
	if remaining < 0 {
		return layerBudget
	}
	if layerBudget <= 0 || remaining < layerBudget {
		return remaining
	}
	return layerBudget
}

// resultOf attaches the identifier the registry declared and keeps one layer's
// mistake from taking the report down with it.
//
// A layer never gets to say which layer it is, and it never gets to end the run.
// An answer that breaks the contract - a status outside the vocabulary, a
// problem reported without a reason from the closed list, a problem with no
// detail line - becomes an unknown with a reason, and a note names the layer and
// what it did.
//
// WHY THIS IS NOT LEFT TO PANIC, WHICH IS WHAT USED TO HAPPEN BY ACCIDENT.
// Assess folds the statuses, folding asks each one for its severity, and
// severity panics on a value outside the four. So a layer returning a zero
// Answer ended the entire run with no report at all: seven working layers, the
// verdict and every note thrown away because the eighth forgot a field. That is
// the reverse of the rule this product is built on - a probe that cannot answer
// degrades, and it degrades ALONE. It also meant the validator's own branch for
// a status outside the vocabulary could never run in production, because the
// panic always arrived first.
//
// THE LAYER'S OWN NOTES GET ITS IDENTIFIER HERE, for the reason the result does,
// and an answer that broke the contract loses them with everything else it said.
func resultOf(id layer.ID, answer Answer) (report.LayerResult, []report.Note) {
	broken := contractBreach(answer)
	if broken == "" {
		admitted := make([]report.Note, 0, len(answer.Notes))
		for _, note := range answer.Notes {
			note.Layer = id
			admitted = append(admitted, note)
		}
		return report.LayerResult{
			ID:       id,
			Status:   answer.Status,
			Reason:   answer.Reason,
			Detail:   answer.Detail,
			Findings: copyFindings(answer.Findings),
		}, admitted
	}

	return report.LayerResult{
		ID:     id,
		Status: status.Unknown,
		Reason: status.ReasonProbeError,
		Detail: "the layer broke its own contract, so nothing it reported was used",
	}, []report.Note{{
		Kind:   report.NoteDegraded,
		Layer:  id,
		Reason: status.ReasonProbeError,
		Detail: fmt.Sprintf("layer %s %s - it was recorded as unknown rather than ending the run", id, broken),
	}}
}

// contractBreach names what is wrong with an answer, or returns empty for one
// that is well formed. The wording is the note's, so it says what the layer did
// rather than what this function checked.
func contractBreach(answer Answer) string {
	switch {
	case !answer.Status.Valid():
		return fmt.Sprintf("answered with the status %q, which is outside the vocabulary", answer.Status)
	case answer.Status.RequiresReason() && !answer.Reason.Valid():
		return fmt.Sprintf("reported %s with the reason %q, which is outside the closed list", answer.Status, answer.Reason)
	case !answer.Status.RequiresReason() && answer.Reason != "":
		return fmt.Sprintf("reported %s and still carried the reason %q", answer.Status, answer.Reason)
	case answer.Status.RequiresDetail() && answer.Detail == "":
		// THE SENTENCE IS REQUIRED OF EVERY STATUS BUT PASS, and it is asked here
		// rather than through RequiresReason because those two stopped being the
		// same question: a layer that ASSESSED something and found it wrong owes
		// the reader words, and owes the closed reason list nothing.
		return fmt.Sprintf("reported %s without a detail line saying what happened", answer.Status)
	}
	// The findings are checked HERE and not only in the report validator, and the
	// difference decides whether a run survives. A malformed finding reaching the
	// validator fails the whole report, so the process ends with an internal
	// error and prints nothing - seven working layers thrown away because the
	// eighth built one row badly. Caught here it costs that one layer.
	for i, finding := range answer.Findings {
		if breach := finding.Breach(); breach != "" {
			return fmt.Sprintf("returned a finding at position %d that %s", i, breach)
		}
	}
	// A NOTE IS CHECKED HERE FOR THE SAME REASON, and the layer attaching itself
	// is a breach too: which layer it is, is said here and nowhere else.
	for i, note := range answer.Notes {
		switch {
		case !note.Kind.Valid():
			return fmt.Sprintf("returned a note at position %d with the kind %q, which is outside the closed list", i, note.Kind)
		case note.Detail == "":
			return fmt.Sprintf("returned a note at position %d that says something is missing and not what", i)
		case note.Reason != "" && !note.Reason.Valid():
			return fmt.Sprintf("returned a note at position %d with the reason %q, which is outside the closed list", i, note.Reason)
		case note.Layer != "":
			return fmt.Sprintf("returned a note at position %d that names a layer itself", i)
		}
	}
	return ""
}

// copyFindings takes the layer's slice out of the layer's hands, WITHOUT
// turning a nil into an empty one.
//
// Two reasons, and the second is the one that would be found late. The
// assembly path rewrites these values when it masks them, and rewriting a slice
// the layer still holds is a defect that only appears once a layer keeps state.
// And the nil stays nil because nil renders as null and empty renders as an
// empty array: the ordinary one-line copy would turn "nobody looked" into "we
// looked and found nothing" in every layer that never ran.
func copyFindings(findings []report.Finding) []report.Finding {
	if findings == nil {
		return nil
	}
	copied := make([]report.Finding, len(findings))
	copy(copied, findings)
	return copied
}

func (o Options) assemble(started time.Time, results []report.LayerResult, notes []report.Note, exceeded bool) report.Report {
	return report.Report{
		Tool: o.Tool,
		Run: report.Run{
			StartedAt:      started,
			Duration:       o.Now().Sub(started),
			Target:         o.Target,
			PrivilegeLevel: o.Privilege,
			Platform:       o.Platform,
			// Read off the redaction rather than carried as a second field, so
			// that the report cannot claim one thing while the masking did
			// another.
			Redacted:       o.Redaction.Mode() == redact.Everything,
			BudgetExceeded: exceeded,
		},
		Verdict: report.Assess(results),
		Layers:  results,
		Notes:   notes,
	}
}

func budgetSkipResult(id layer.ID) report.LayerResult {
	return report.LayerResult{
		ID:     id,
		Status: status.Unknown,
		Reason: status.ReasonSkippedBudget,
		Detail: "the run was out of time before this layer started",
	}
}

func budgetSkipNote(id layer.ID) report.Note {
	return report.Note{
		Kind:   report.NoteSkipped,
		Layer:  id,
		Reason: status.ReasonSkippedBudget,
		Detail: "the run exceeded its overall time budget and did not walk this layer",
	}
}
