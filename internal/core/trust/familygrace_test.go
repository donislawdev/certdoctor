package trust

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/fanout"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// TestAProbeThatGaveUpOnAStartStillHandsBackItsRows is OBS265 at this layer: a
// probe waits fanout.Grace past its time for a program start that does not come
// back - probe's runWithin - and then hands back the rows it holds. This layer
// waits familyGrace, a second longer, so those rows are kept. With the two equal
// the layer stopped listening as the rows arrived.
//
// THE CANARY is TestAFamilyThatNeverAnswersIsLeftBehind in layer_test.go: a probe still
// running past familyGrace is left behind, so this wait is not unbounded.
func TestAProbeThatGaveUpOnAStartStillHandsBackItsRows(t *testing.T) {
	yesTrusts := true
	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{
		descriptors[1].ID: func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
			<-ctx.Done()
			<-time.After(fanout.Grace)
			return []report.TrustStore{aStore("git", "held", &yesTrusts, "")}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	got := Ask(ctx, in)
	held, left := false, false
	for _, finding := range got.Findings {
		if finding.Kind != report.FindingTrustStore {
			continue
		}
		held = held || finding.TrustStore.Instance == "held"
		left = left || strings.Contains(finding.TrustStore.NotAssessed, "stopped waiting for it")
	}
	if !held || left {
		t.Errorf("the row the probe held is kept: %v, a family was left behind: %v - want kept and none left", held, left)
	}
}
