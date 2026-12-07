package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// The top line over layers that had nothing to check - ADR162, three decisions
// the owner made on 2026-12-07. The cases are the targets measured on the binary
// that day and the shapes around them.

// TestTheVerdictSaysWhatHadNothingToCheck is the sentence and the layer it
// points at, from one table, so a case cannot be added for one of them alone -
// the rule causeScenarios keeps.
func TestTheVerdictSaysWhatHadNothingToCheck(t *testing.T) {
	const address = "the target is an address, so there is no name to resolve"
	given := "the address given as the target did not accept a connection: it refused the connection - the address answers, and nothing there accepts connections on port 1"
	creds := LayerResult{ID: layer.Proxy, Status: status.Unknown, Reason: status.ReasonCredentialsRequired, Detail: wantsCreds}
	silent := row(layer.TCP, status.Warn, "1 of 2 address(es) accepted a connection - 1 of them did not answer within 10 s")
	run := func(resolution, proxy, tcp, tls LayerResult) []LayerResult {
		return []LayerResult{pass(layer.Context), resolution, proxy, tcp, tls, skipped(layer.TrustMatrix, "x")}
	}
	plaintext := skipped(layer.TLS, PlaintextTarget)
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"https://127.0.0.1:1, measured: the address given is named, and no layer is called unassessed",
			run(skipped(layer.Resolution, address), pass(layer.Proxy), row(layer.TCP, status.Fail, given), skipped(layer.TLS, "x")), layer.TCP,
			"T" + given[1:] + ". 3 of 6 diagnostic layers had nothing to check."},
		{"https://1.1.1.1, measured: only L1 had nothing to check, and that is all the tail says",
			[]LayerResult{pass(layer.Context), skipped(layer.Resolution, address), pass(layer.Proxy), pass(layer.TCP), pass(layer.TLS), pass(layer.TrustMatrix)}, noLayer,
			"Everything assessed passed. 1 of 6 diagnostic layers had nothing to check."},
		{"http://example.com, measured: TLS was never looked at, so the top line says so in L4's words",
			run(pass(layer.Resolution), pass(layer.Proxy), pass(layer.TCP), plaintext), layer.TLS,
			"Everything assessed passed, but " + PlaintextTarget + ". 2 of 6 diagnostic layers had nothing to check."},
		{"the proxy wants credentials and the target is http://: one but, the proxy's first in layer order",
			run(pass(layer.Resolution), creds, pass(layer.TCP), plaintext), layer.Proxy,
			"Everything assessed passed, but " + wantsCreds + ". 1 of 6 diagnostic layers could not be assessed, and 2 had nothing to check."},
		{"the target is http:// and an address stayed silent: one but, the scheme's first, and the warning still counted",
			run(pass(layer.Resolution), pass(layer.Proxy), silent, plaintext), layer.TLS,
			"Everything assessed passed, but " + PlaintextTarget + ". Warnings in 1 of 6 diagnostic layers. 2 of 6 diagnostic layers had nothing to check."},
		{"an L4 with nothing to check and another line is not quoted: the whole line decides, never a part of it",
			run(pass(layer.Resolution), pass(layer.Proxy), pass(layer.TCP), skipped(layer.TLS, "the target was given as an http:// address")), noLayer,
			"Everything assessed passed. 2 of 6 diagnostic layers had nothing to check."},
		{"the same line on an L4 that could not be assessed is not quoted: the reason decides too",
			run(pass(layer.Resolution), pass(layer.Proxy), pass(layer.TCP), row(layer.TLS, status.Unknown, PlaintextTarget)), noLayer,
			"Everything assessed passed. 1 of 6 diagnostic layers could not be assessed, and 1 had nothing to check."},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Assess(c.rows)
			if got.Sentence != c.want {
				t.Errorf("\n got %q\nwant %q", got.Sentence, c.want)
			}
			if got.Layer != c.about {
				t.Errorf("the verdict points at %q, want %q", got.Layer, c.about)
			}
		})
	}
}

// TestTheTailCountsLayersWithNothingToCheckApart is the first decision, checked
// over every combination of statuses and, for each, every way of choosing which
// unknown rows had nothing to check: the two counts are the rows' own reasons,
// they add up to the unknown layers, and the sentence says each one only when it
// is not zero.
func TestTheTailCountsLayersWithNothingToCheckApart(t *testing.T) {
	// The canary: the tail this decision replaced, read against a run with one
	// layer of each kind, must be caught.
	if tailMismatch("Everything assessed passed. 2 of 6 diagnostic layers could not be assessed.", 1, 1, 6) == "" {
		t.Fatal("the check passed a tail that counts a layer with nothing to check as unassessed")
	}
	everyCombinationUpTo(t, 4, func(statuses []status.Status) {
		var unknown []int
		for i, s := range statuses {
			if s == status.Unknown {
				unknown = append(unknown, i)
			}
		}
		if len(statuses) == 0 || len(unknown) == len(statuses) {
			return
		}
		for mask := 0; mask < 1<<len(unknown); mask++ {
			rows := resultsFor(statuses)
			idle := 0
			for bit, i := range unknown {
				rows[i].Detail = fmt.Sprintf("detail of %s", rows[i].ID)
				rows[i].Reason = status.ReasonTimeout
				if mask&(1<<bit) != 0 {
					rows[i].Reason = status.ReasonNothingToCheck
					idle++
				}
			}
			sentence := Assess(rows).Sentence
			if why := tailMismatch(sentence, len(unknown)-idle, idle, len(statuses)); why != "" {
				t.Errorf("layers %v with %d of them having nothing to check: %s", statuses, idle, why)
			}
		}
	})
}

// tailMismatch says what is wrong with the end of a sentence that counts the
// unknown layers, or returns empty when it is right.
func tailMismatch(sentence string, unassessed, idle, total int) string {
	var want string
	switch {
	case unassessed > 0 && idle > 0:
		want = fmt.Sprintf(" %d of %d diagnostic layers could not be assessed, and %d had nothing to check.", unassessed, total, idle)
	case unassessed > 0:
		want = fmt.Sprintf(" %d of %d diagnostic layers could not be assessed.", unassessed, total)
	case idle > 0:
		want = fmt.Sprintf(" %d of %d diagnostic layers had nothing to check.", idle, total)
	default:
		if strings.Contains(sentence, "could not be assessed") || strings.Contains(sentence, "nothing to check") {
			return fmt.Sprintf("%q counts unknown layers in a run that has none", sentence)
		}
		return ""
	}
	if !strings.HasSuffix(sentence, want) {
		return fmt.Sprintf("%q does not end with %q", sentence, want)
	}
	return ""
}
