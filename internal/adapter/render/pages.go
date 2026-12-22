package render

import (
	"fmt"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// What the two page formats, markdown and HTML, say in the same words. Each
// format keeps its own dress - the marker in front, how a value is escaped and
// how a verbatim one is set apart - and the words are written once here, so a
// line added for one format cannot go missing from the other.

// pageRow is one line under a finding.
type pageRow struct {
	// format is our own sentence with one %s for every value.
	format string
	values []string
	// verbatim values are shown as they stand - a name, a path, a fingerprint.
	verbatim bool
	// caveat marks a sentence about what the row does not settle.
	caveat bool
}

// text is the row with every value passed through show first. The format is
// ours and needs no escaping, the values came off a machine or out of somebody
// else's certificate and do.
func (r pageRow) text(show func(string) string) string {
	shown := make([]any, 0, len(r.values))
	for _, value := range r.values {
		shown = append(shown, show(value))
	}
	return fmt.Sprintf(r.format, shown...)
}

// authorityRows are who signed the chain and how widely this machine holds that
// signer.
func authorityRows(authority report.SigningAuthority) []pageRow {
	rows := []pageRow{
		{format: "signed by: %s", values: []string{authority.Issuer}, verbatim: true},
		{format: "evidence: leaf fingerprint %s", values: []string{authority.LeafFingerprint}, verbatim: true},
		{format: "how widely this machine holds it: %s", values: []string{string(authority.HeldBy)}},
	}
	if len(authority.TrustingStores) > 0 {
		rows = append(rows, pageRow{format: "held by: %s", values: []string{strings.Join(authority.TrustingStores, ", ")}, verbatim: true})
	}
	if len(authority.RefusingStores) > 0 {
		rows = append(rows, pageRow{format: "not held by: %s", values: []string{strings.Join(authority.RefusingStores, ", ")}, verbatim: true})
	}
	if inspection := authority.Inspection; inspection != nil {
		rows = append(rows, pageRow{format: "inspection product: %s, named in the issuer's %s",
			values: []string{inspection.Product, inspection.MatchedAttribute}})
	}
	// LAST AND ALWAYS, the discipline inviolable rule 21 asks for: a heuristic
	// names itself as one wherever it is shown. A page is the surface where that
	// matters most, because a coloured block reads as a stronger claim than the
	// same sentence in a line of console text.
	if authority.Caveat != "" {
		rows = append(rows, pageRow{format: "note: %s", values: []string{authority.Caveat}, caveat: true})
	}
	return rows
}

// runLine says when a run started, on what, with which rights and how long it
// took.
//
// THE TIMESTAMP IS THE ONE A PERSON CAN USE, not the one the machine readable
// document carries. Terminal.writeHeading explains the split: nanoseconds exist
// so two runs inside one second can be ordered by a program, and nobody reads
// them. A page is read by a person, so it gets seconds.
func runLine(run report.Run) string {
	return fmt.Sprintf("%s - %s/%s - privilege: %s - took %s",
		run.StartedAt.UTC().Format(time.RFC3339), run.Platform.OS, run.Platform.Arch,
		run.PrivilegeLevel, run.Duration.Round(time.Millisecond))
}
