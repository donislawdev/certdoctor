package trust

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// TestAProbeThatFailedSpeaksForEveryFamilyItAsks - the probe of python finds pip
// as well, and pip has none of its own, so a report without a row for it would
// say what a machine without pip says. Every probe that asks for others is
// tried, and git, which asks for nobody, gets its one row.
func TestAProbeThatFailedSpeaksForEveryFamilyItAsks(t *testing.T) {
	asks := map[string][]string{"git": {"git"}}
	for _, d := range All() {
		if d.AskedBy != "" {
			if asks[d.AskedBy] == nil {
				asks[d.AskedBy] = []string{d.AskedBy}
			}
			asks[d.AskedBy] = append(asks[d.AskedBy], d.Runtime)
		}
	}
	if len(asks) < 4 {
		t.Fatalf("only %v are asked, and pip, npm, pwsh and gcloud each come from a probe of another", asks)
	}
	for id, families := range asks {
		in := probesOf(nil)
		in.Probes = map[string]Probe{id: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			return nil, errors.New("the file is locked")
		}}
		got := Ask(context.Background(), in)
		var rows []string
		for _, f := range got.Findings {
			rows = append(rows, f.TrustStore.Runtime)
			if f.TrustStore.Instance != f.TrustStore.Runtime || !strings.Contains(f.TrustStore.NotAssessed, "the file is locked") ||
				strings.Contains(f.Summary, "together with "+id) == (f.TrustStore.Runtime == id) {
				t.Errorf("%s: the row of %s says %q and %q", id, f.TrustStore.Runtime, f.Summary, f.TrustStore.NotAssessed)
			}
		}
		if got.Status != status.Unknown || !slices.Equal(rows, families) {
			t.Errorf("the probe of %s failed: %s with rows for %v, want %v", id, got.Status, rows, families)
		}
	}
}
