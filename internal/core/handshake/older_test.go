package handshake

import (
	"context"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// shakeNeeding answers each address the table names with a completed handshake
// over a whole chain that needed the older offer, and every other address with
// an ordinary one.
func shakeNeeding(answers map[string]Presented) Shake {
	ordinary := shakeReturning(completeChain("aa"))
	return func(ctx context.Context, address string, port int, name string) (Presented, error) {
		if shown, ok := answers[address]; ok {
			return shown, nil
		}
		return ordinary(ctx, address, port, name)
	}
}

// needing is an ordinary completed handshake that needed what kind says from
// the older offer, agreed at version with suite.
func needing(kind Older, version, suite string) Presented {
	shown, _ := shakeReturning(completeChain("aa"))(context.Background(), "", 0, "")
	shown.Older, shown.Version, shown.CipherSuiteName = kind, version, suite
	return shown
}

// TestWhatTheOlderOfferWasNeededForDecidesTheLayer is ADR159, decided by the
// owner on 2026-12-01: a version below TLS 1.2 and RC4 fail, another suite Go
// leaves out warns, and the ordinary handshake beside them is the canary that
// says the sentence and the clause are not on every row.
//
// Measured with probe S37: tls-v1-0.badssl.com, rc4.badssl.com and
// static-rsa.badssl.com completed only on the older offer, with these terms.
func TestWhatTheOlderOfferWasNeededForDecidesTheLayer(t *testing.T) {
	for _, c := range []struct {
		name   string
		shown  Presented
		want   status.Status
		says   []string
		clause string
	}{
		{"TLS 1.0", needing(OlderVersion, "TLS 1.0", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"), status.Fail,
			[]string{"the server completed a handshake only at TLS 1.0", "RFC 8996"}, ", and it answered only at TLS 1.0"},
		{"RC4", needing(OlderRC4, "TLS 1.2", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), status.Fail,
			[]string{"only with TLS_ECDHE_RSA_WITH_RC4_128_SHA", "RFC 7465"}, ", and it answered only with an older cipher suite"},
		{"a suite Go leaves out", needing(OlderSuite, "TLS 1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384"), status.Warn,
			[]string{"only with TLS_RSA_WITH_AES_256_GCM_SHA384", "programs written in Go leave out", report.OlderSuiteClose},
			", and it answered only with an older cipher suite"},
		{"nothing older", needing(OlderNone, "TLS 1.3", "TLS_AES_128_GCM_SHA256"), status.Pass,
			[]string{"presented the same chain"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": c.shown})))
			if got.Status != c.want {
				t.Errorf("the layer answered %s, want %s: %q", got.Status, c.want, got.Detail)
			}
			for _, want := range c.says {
				if !strings.Contains(got.Detail, want) {
					t.Errorf("the layer's line does not say %q: %q", want, got.Detail)
				}
			}
			summary := got.Findings[0].Summary
			if c.clause == "" && strings.Contains(summary, "answered only") {
				t.Errorf("an ordinary handshake's row speaks of the older offer: %q", summary)
			}
			if c.clause != "" && !strings.Contains(summary, c.clause) {
				t.Errorf("the row does not say %q: %q", c.clause, summary)
			}
			// THE CHAIN STILL GOES TO L5: the older offer is how it arrived, and
			// whether this machine trusts it is a question of its own. The test
			// chain carries no DER, so the leaf is what crosses the seam here.
			if got.Leaf == nil {
				t.Error("a completed handshake handed L5 no leaf to judge")
			}
		})
	}
}

// TestOneAddressOnTheOlderOfferIsCounted: a client sent to that address is
// refused, whatever the address beside it speaks - so the layer fails, and the
// line says how many rather than blaming the server as a whole.
func TestOneAddressOnTheOlderOfferIsCounted(t *testing.T) {
	in := workingInput(shakeNeeding(map[string]Presented{
		"192.0.2.11": needing(OlderVersion, "TLS 1.1", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
	}))
	in.Addresses = func() []string { return []string{"192.0.2.10", "192.0.2.11"} }

	got := Ask(context.Background(), in)
	if got.Status != status.Fail || !strings.HasPrefix(got.Detail, "1 of 2 address(es) completed a handshake only at TLS 1.1") {
		t.Errorf("one address of two on TLS 1.1 answered %s: %q", got.Status, got.Detail)
	}
}

// TestAForbiddenVersionIsSaidBeforeAName: a client following RFC 8996 stops at
// the server's hello and never sees the certificate, so the version is the
// first thing to fix - and a warning about the chain never outranks it.
func TestAForbiddenVersionIsSaidBeforeAName(t *testing.T) {
	shown := needing(OlderVersion, "TLS 1.0", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
	shown.Name = NameNotCovered
	got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": shown})))
	if !strings.Contains(got.Detail, "only at TLS 1.0") {
		t.Errorf("a version the RFCs forbid was not the layer's line: %q", got.Detail)
	}

	// A suite only Go leaves out is a warning, so a failure outranks it.
	suite := needing(OlderSuite, "TLS 1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384")
	suite.Name = NameNotCovered
	got = Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": suite})))
	if got.Status != status.Fail || strings.Contains(got.Detail, "older") || strings.Contains(got.Detail, report.OlderSuiteClose) {
		t.Errorf("a warning about the suite took the line from a name the certificate does not cover: %s %q", got.Status, got.Detail)
	}
}

// TestAServerRefusingEveryOfferIsNotBlamed is the other half of ADR159: probe
// S37 found dh1024 and dh2048.badssl.com refusing both offers, and OpenSSL
// completing both with a suite this program's library does not have.
func TestAServerRefusingEveryOfferIsNotBlamed(t *testing.T) {
	in := workingInput(shakeBy(map[string]error{"192.0.2.10": ErrRefusedEveryOffer}))
	got := Ask(context.Background(), in)
	if got.Status != status.Unknown || got.Reason != status.ReasonUndetermined {
		t.Fatalf("a server refusing every offer left the layer at %s/%s, want %s/%s",
			got.Status, got.Reason, status.Unknown, status.ReasonUndetermined)
	}
	for _, want := range []string{"1 of 1 address(es)", "down to TLS 1.0", "DHE", "cannot be told here"} {
		if !strings.Contains(got.Detail, want) {
			t.Errorf("the layer's line does not say %q: %q", want, got.Detail)
		}
	}
	if rows := rowsOf(got); len(rows) != 1 || !strings.Contains(rows[0].NotCompleted, "down to TLS 1.0") {
		t.Errorf("the row does not say both offers were refused: %+v", rows)
	}

	// The refusal a server gives the first offer alone is still the server's.
	got = Ask(context.Background(), workingInput(shakeBy(map[string]error{"192.0.2.10": ErrRejected})))
	if got.Status != status.Fail {
		t.Errorf("a server refusing after its certificates arrived answered %s, and it is the server's failure", got.Status)
	}
}
