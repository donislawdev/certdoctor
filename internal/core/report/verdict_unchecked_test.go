package report

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// TestTheVerdictNamesAProgramThatChecksNothing - ADR169, decided by the owner
// on 2026-12-15: with no failure, the line of a program that checks no
// certificate follows "Everything assessed passed, but", as the last "but",
// and the verdict points at L5. The twins keep the rung on the field rather
// than on the words: a row that could not be judged says the same kind of
// thing and stays a count.
func TestTheVerdictNamesAProgramThatChecksNothing(t *testing.T) {
	off := "git a checks no certificate: GIT_SSL_NO_VERIFY is set, so git accepts whatever certificate a server sends"
	unchecked := Finding{Kind: FindingTrustStore, Summary: off, TrustStore: &TrustStore{Runtime: "git", Instance: "a",
		NotAssessed: "GIT_SSL_NO_VERIFY is set", VerificationOff: &VerificationOff{Setting: "GIT_SSL_NO_VERIFY"}}}
	unsaid := unchecked
	unsaid.Summary = ""
	l5 := func(findings ...Finding) LayerResult {
		return row(layer.TrustMatrix, status.Warn, "all 1 store(s) found trust the presented chain", findings...)
	}
	ending := "the server's certificate CN=partner.test expires on 2026-12-11, in 10 days, with less than a quarter of its validity left - " + EndingClose
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"a program that checks nothing beside a store that trusts: its line",
			timedRun(pass(layer.TLS), l5(storeTrusting("curl"), unchecked)), layer.TrustMatrix,
			"Everything assessed passed, but " + off + ". Warnings in 1 of 6 diagnostic layers."},
		{"and a certificate ending soon: the end first, as the last but but one",
			timedRun(timedTLS(status.Warn, ending), l5(storeTrusting("curl"), unchecked)), layer.TLS,
			"Everything assessed passed, but " + ending + ". Warnings in 2 of 6 diagnostic layers."},
		{"a row without a line names nothing",
			timedRun(pass(layer.TLS), l5(storeTrusting("curl"), unsaid)), noLayer,
			"Everything assessed passed. Warnings in 1 of 6 diagnostic layers."},
		{"a row that could not be judged is not a program that checks nothing",
			timedRun(pass(layer.TLS), l5(storeTrusting("curl"), storeUndetermined("git", "a", "no permission"))), noLayer,
			"Everything assessed passed. Warnings in 1 of 6 diagnostic layers."},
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
