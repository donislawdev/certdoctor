package report

import (
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// The verdict over a date in the path - ADR157. A leaf outside its validity is
// L4's failure and is said by L4's rung. A certificate after the leaf is only
// L4's warning, and its line is quoted after the stores' count when every
// refusing store gives the same reason and the line opens with the clause
// SentExpired or SentNotYetValid builds from a certificate in the chain.

var (
	r3Ended  = time.Date(2025, 9, 15, 16, 0, 0, 0, time.UTC)
	r3Starts = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	r3       = Certificate{Subject: "CN=R3", NotBefore: r3Starts, NotAfter: r3Ended}
)

// timedTLS is L4 with the chain a leaf and r3, warning in detail.
func timedTLS(s status.Status, detail string) LayerResult {
	return row(layer.TLS, s, detail, Finding{Kind: FindingTLSHandshake,
		TLSHandshake: &TLSHandshake{Completed: true, ChainComplete: true, Chain: []Certificate{{Subject: "CN=partner.test"}, r3}}})
}

// refusingFor is L5 with two of three stores refusing for why.
func refusingFor(why TrustFailure) LayerResult {
	return row(layer.TrustMatrix, status.Fail, l5TwoRefuse, storeRefusing("curl", why), storeRefusing("git", why), storeTrusting("java"))
}

func timedRun(tls, trust LayerResult) []LayerResult {
	return []LayerResult{pass(layer.Context), pass(layer.Resolution), pass(layer.Proxy), pass(layer.TCP), tls, trust}
}

const (
	leafEnded = "the server's certificate CN=partner.test expired on 2015-04-12 - this machine's clock reads 2026-12-01 (UTC)"
	r3Tail    = " - this machine's clock reads 2026-12-01 (UTC), and a client that builds its path through it refuses the connection"
)

func TestTheVerdictSaysWhichCertificateIsOutOfTimeAndSince(t *testing.T) {
	sentEnded := SentExpired("CN=R3", r3Ended, false) + r3Tail
	sameDay := SentExpired("CN=R3", r3Ended, true) + " - this machine's clock reads 2025-09-15 18:00 UTC, and a client that builds its path through it refuses the connection"
	sentEarly := SentNotYetValid("CN=R3", r3Starts, false) + ", and this machine's clock reads 2026-12-01 (UTC) - a client that builds its path through it refuses the connection, and a clock behind the real date is the usual cause"
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"a leaf past its end: L4 fails, and its line is the cause",
			timedRun(timedTLS(status.Fail, leafEnded), refusingFor(Expired)), layer.TLS,
			"The server's certificate CN=partner.test expired on 2015-04-12 - this machine's clock reads 2026-12-01 (UTC). Failures in 2 of 6 diagnostic layers."},
		{"a certificate after the leaf past its end, and the stores agree on the date: L4's line after their count",
			timedRun(timedTLS(status.Warn, sentEnded), refusingFor(Expired)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain - CN=R3, which the server sent, expired on 2025-09-15" + r3Tail + ". Warnings in 1 of 6 diagnostic layers."},
		{"the same with the time of day, which L4 adds on the clock's own date",
			timedRun(timedTLS(status.Warn, sameDay), refusingFor(Expired)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain - " + sameDay + ". Warnings in 1 of 6 diagnostic layers."},
		{"a certificate after the leaf not valid yet, and the stores agree",
			timedRun(timedTLS(status.Warn, sentEarly), refusingFor(NotYetValid)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain - " + sentEarly + ". Warnings in 1 of 6 diagnostic layers."},
		{"L4's line is about the other end of the date than the stores: the reason alone",
			timedRun(timedTLS(status.Warn, sentEnded), refusingFor(NotYetValid)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain - a certificate in the path is not valid yet. Warnings in 1 of 6 diagnostic layers."},
		{"the stores refuse for a date and L4 warns about something else: the reason alone",
			timedRun(timedTLS(status.Warn, l4Incomplete), refusingFor(Expired)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain - a certificate in the path is past its validity. Warnings in 1 of 6 diagnostic layers."},
		{"the stores refuse for an unknown authority beside L4's line: not a date, so not quoted",
			timedRun(timedTLS(status.Warn, sentEnded), refusingFor(UnknownAuthority)), layer.TrustMatrix,
			"2 of 3 store(s) do not trust the presented chain. Warnings in 1 of 6 diagnostic layers."},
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

func TestAMomentIsWrittenInUTCWhateverZoneItCameIn(t *testing.T) {
	warsaw := time.FixedZone("CET", 3600)
	late := time.Date(2026, 12, 2, 0, 30, 0, 0, warsaw)
	if got := When(late, false); got != "2026-12-01" {
		t.Errorf("a date half an hour after midnight in Warsaw came out %q, want the UTC date", got)
	}
	if got := When(late, true); got != "2026-12-01 23:30 UTC" {
		t.Errorf("the precise moment came out %q", got)
	}
}
