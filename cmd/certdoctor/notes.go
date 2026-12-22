package main

import (
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/dns"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// standingNotes are the shortfalls this build has no matter what it is asked to
// do.
//
// Each entry names one thing that is not built or not established, and each
// disappears the day that thing arrives - this list is meant to shrink to
// nothing. An empty notes array claims the run held nothing back, so these are
// not decoration: they are what will make that claim mean something when it is
// finally true.
// The blanket note that used to head this list is GONE, and its removal is the
// point rather than a tidy-up. It read "no diagnostic layer is implemented yet",
// which stopped being true the day L0 started reading this machine's context. A
// note kept past the arrival of the thing it announced is worse than no note:
// it teaches people that notes are boilerplate, and then the one that mattered
// goes unread with the rest. What it used to say is now COUNTED rather than
// asserted - the verdict names how many layers could not be assessed, and each
// of those layers says so in its own row, with a reason.
var standingNotes = []report.Note{
	{
		Kind:   report.NoteUndetermined,
		Field:  "run.platform.container",
		Detail: "certdoctor does not detect containers yet, so this is left empty rather than answered no",
	},
	// THE REPORT COVERS THE MACHINE IT RAN ON AND SAYS SO HERE, since ADR108
	// took the container layer out of it. L6 used to stand in every run as
	// UNKNOWN "not implemented", which said this too and also kept every healthy
	// run from ending with code 0. --in, --image and --compare are refused with
	// a reason when somebody asks. This note goes when L6 comes back.
	{
		Kind:  report.NoteNotImplemented,
		Field: "layers",
		Detail: "diagnosis from inside a container is not built yet, so this report covers the machine it ran on " +
			"and nothing else - to look inside a container, run certdoctor there",
	},
	// THE DOCUMENT SAYS OUT LOUD THAT IT IS NOT STABLE YET, and it says it HERE
	// rather than only in a document nobody reading --json will ever open.
	//
	// The schema moved three times in one day - a field for silence, a field for
	// the divergence of the two views, a seventh reason - and every one of those
	// was the right call precisely because nothing is released. A consumer who
	// pins this version has no way to know that from the number alone, and
	// finding out from a broken pipeline is the expensive way to be told.
	//
	// IT DISAPPEARS AT 1.0.0, and that is the whole design: a note that never
	// goes away teaches people that notes are boilerplate, and then the one that
	// mattered goes unread with the rest. It points at CHANGELOG.md, where every
	// change to the document is marked [contract], because the technical
	// changelog is not part of the repository and nobody reading --json can
	// open it.
	{
		Kind:  report.NoteUndetermined,
		Field: "schema_version",
		Detail: "this schema is still moving and will keep moving until certdoctor reaches 1.0.0 - " +
			"pin this version only if you are prepared to update, and read CHANGELOG.md before you do",
	},
}

// pendingNotes is the standing list plus whatever this particular invocation
// added to it.
func pendingNotes(shown targetReduction, privilege report.PrivilegeLevel, found dns.Nameservers,
	probes map[string]trust.Probe) []report.Note {
	notes := append([]report.Note{}, standingNotes...)
	notes = append(notes, trustCoverageNote(probes))
	if note, trimmed := resolverTrimNote(found); trimmed {
		notes = append(notes, note)
	}
	// An unknown privilege level is a legitimate answer and it is also the one
	// that makes a later comparison of two reports meaningless, so it is never
	// left to be noticed in the field alone. When the level IS established this
	// note disappears - a note that never goes away teaches people to skip
	// notes, and then the one that mattered goes with them.
	if privilege == report.PrivilegeUnknown {
		notes = append(notes, report.Note{
			Kind:   report.NoteUndetermined,
			Field:  "run.privilege_level",
			Detail: "the operating system did not answer when asked what privilege this process runs with, so the level is left unknown rather than guessed",
		})
	}
	if shown.removed {
		notes = append(notes, report.Note{
			Kind:  report.NoteReduced,
			Field: "run.target",
			Detail: "parts of the target were masked out of the report: user info, the values of any query parameters, " +
				"and the path, which is shown as a marker because deciding which path segments are identifiers would take a threshold nobody has measured",
		})
	}
	return notes
}

// resolverTrimNote says that this machine records resolvers this run did not
// ask, and why.
//
// WITHOUT IT THE TRIMMING IS INVISIBLE, WHICH IS THE ONE THING IT MAY NOT BE. A
// list cut to three reads exactly like a machine configured with three, and
// somebody comparing the report against their own resolv.conf would find the
// report wrong with no way to tell why. Inviolable rule 1: a run that did less
// than it promised says so.
//
// IT IS NoteSkipped RATHER THAN A NEW KIND. The vocabulary is closed and this is
// planned work that was not done - the same shape as an address the budget never
// reached - so it needs no addition to a public contract.
func resolverTrimNote(found dns.Nameservers) (report.Note, bool) {
	if found.BeyondLimit == 0 && found.Repeated == 0 {
		return report.Note{}, false
	}
	var why string
	switch {
	case found.Repeated == 0:
		why = fmt.Sprintf("%d were past the limit", found.BeyondLimit)
	case found.BeyondLimit == 0:
		why = fmt.Sprintf("%d repeated an address already on the list", found.Repeated)
	default:
		why = fmt.Sprintf("%d were past the limit and %d repeated an address already on the list",
			found.BeyondLimit, found.Repeated)
	}
	return report.Note{
		Kind:  report.NoteSkipped,
		Layer: layer.Resolution,
		Field: "findings[].name_resolution.resolver",
		Detail: fmt.Sprintf("%s names more resolvers than this run asked: %s. "+
			"This platform's own resolver reads three and no more - measured in Go's dnsconfig_unix.go and in glibc's MAXNS - "+
			"so asking a fourth would compare this report against a lens that could never have asked it",
			found.From, why),
	}, true
}

// trustCoverageNote says which runtimes this build is able to ask.
//
// IT REPLACED A NOTE THAT WENT STALE THE MOMENT L5 STARTED WORKING, and the
// replacement is derived rather than written. The old one said the matrix "is
// not built yet and is absent from this report" - which the binary then printed
// three lines below a matrix. That is the exact failure the comment on
// standingNotes warns about, and it was caught by running the program rather
// than by any test.
//
// DELETING IT OUTRIGHT WOULD HAVE BEEN THE OTHER MISTAKE. The matrix is real and
// it is PARTIAL: docs/20 describes thirteen runtime families and this build has
// probes for some of them. A report that showed a partial matrix and said
// nothing would be a run that did less than it promised while looking complete -
// inviolable rule 1. So the note stays and tells the truth instead, and it is
// built FROM THE REGISTRY, so the day a probe arrives this sentence changes by
// itself rather than waiting for somebody to remember it.
// The registry is a parameter so BOTH branches can be reached from a test - a
// build with no probes at all is a real state during a port to a new platform,
// and a branch nothing can execute is a branch nothing proves.
//
// AND IT IS THE REGISTRY AS WIRED, NOT AS DECLARED - ADR103. The platform's own
// store is declared everywhere and read only on Windows in this slice, so a
// note built from the declarations alone would tell a Linux reader that a family
// was asked when nobody looked - the opposite lie to the one this note replaced.
func trustCoverageNote(probes map[string]trust.Probe) report.Note {
	return coverageNoteFor(wired(trust.All(), probes))
}

// wired keeps the descriptors this run has a probe for, in registry order. A
// family whose rows another probe writes - pip's come from python's - is asked
// when that probe is wired.
func wired(descriptors []trust.Descriptor, probes map[string]trust.Probe) []trust.Descriptor {
	out := make([]trust.Descriptor, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if probes[descriptor.ID] != nil || descriptor.AskedBy != "" && probes[descriptor.AskedBy] != nil {
			out = append(out, descriptor)
		}
	}
	return out
}

func coverageNoteFor(descriptors []trust.Descriptor) report.Note {
	asked := make([]string, 0, len(descriptors))
	for _, descriptor := range descriptors {
		asked = append(asked, descriptor.Runtime)
	}
	if len(asked) == 0 {
		return report.Note{
			Kind:   report.NoteNotImplemented,
			Field:  "trust_matrix",
			Detail: "this build has no runtime probes, so the trust matrix is empty rather than complete",
		}
	}
	return report.Note{
		Kind:  report.NoteNotImplemented,
		Field: "trust_matrix",
		Detail: fmt.Sprintf(
			"the trust matrix asks only the runtimes this build has probes for (%s) - the other families are not asked yet, "+
				"so an absent runtime here means nobody looked rather than nothing was found",
			strings.Join(asked, ", ")),
	}
}
