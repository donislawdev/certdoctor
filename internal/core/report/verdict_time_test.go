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

// TestTheVerdictGivesTheEndOfACertificateEndingSoon - ADR157, decided by the
// owner on 2026-12-01: with no failure, L4's line over a certificate that ends
// soon follows "Everything assessed passed, but", and the verdict points at L4.
// A "but" about something nobody could judge still goes first, and a warning
// in L4 about anything else stays a count.
func TestTheVerdictGivesTheEndOfACertificateEndingSoon(t *testing.T) {
	left := ", in 10 days, with less than a quarter of its validity left - " + EndingClose
	leaf := "the server's certificate CN=partner.test expires on 2026-12-11" + left
	oneOfTwo := "the certificate 1 of 2 address(es) presented, CN=old.partner.test, expires on 2026-12-11" + left
	sent := "CN=R3, which the server sent, expires on 2026-12-11" + left
	wpad := LayerResult{ID: layer.Proxy, Status: status.Unknown, Reason: status.ReasonUndetermined, Detail: "a PAC script could not be read"}
	trusted := row(layer.TrustMatrix, status.Pass, "", storeTrusting("curl"))
	noStore := row(layer.TrustMatrix, status.Unknown, "none of the 1 store(s) found could be assessed",
		storeUndetermined(RuntimeSystemStore, "ubuntu", noBundle))
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"the server's certificate ends soon: its end in the top line",
			timedRun(timedTLS(status.Warn, leaf), trusted), layer.TLS,
			"Everything assessed passed, but " + leaf + ". Warnings in 1 of 6 diagnostic layers."},
		{"the certificate one address of two presented, which no row carries: the line is still quoted",
			timedRun(timedTLS(status.Warn, oneOfTwo), trusted), layer.TLS,
			"Everything assessed passed, but " + oneOfTwo + ". Warnings in 1 of 6 diagnostic layers."},
		{"a certificate after the leaf ends soon",
			timedRun(timedTLS(status.Warn, sent), trusted), layer.TLS,
			"Everything assessed passed, but " + sent + ". Warnings in 1 of 6 diagnostic layers."},
		{"beside a proxy layer that could not be judged, as on Windows with WPAD on: the end, and the layer counted",
			[]LayerResult{pass(layer.Context), pass(layer.Resolution), wpad, pass(layer.TCP), timedTLS(status.Warn, leaf), trusted}, layer.TLS,
			"Everything assessed passed, but " + leaf + ". Warnings in 1 of 6 diagnostic layers. 1 of 6 diagnostic layers could not be assessed."},
		{"beside the platform with no store: one but, and the store's goes first",
			timedRun(timedTLS(status.Warn, leaf), noStore), layer.TrustMatrix,
			"Everything assessed passed, but system-store ubuntu could not be assessed: " + noBundle + ". Warnings in 1 of 6 diagnostic layers. 1 of 6 diagnostic layers could not be assessed."},
		{"L4 warns about a chain without its issuer: a count, as before",
			timedRun(timedTLS(status.Warn, l4Incomplete), trusted), noLayer,
			"Everything assessed passed. Warnings in 1 of 6 diagnostic layers."},
		{"the close on a layer that does not warn is not the ending line: the status decides, not the words alone",
			timedRun(timedTLS(status.Pass, leaf), trusted), noLayer,
			everythingPassed},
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

// TestTheVerdictSaysAnAddressStayedSilent - ADR158, decided by the owner on
// 2026-12-01: with no failure, L3's warning about a silent address follows
// "Everything assessed passed, but", before a certificate that ends soon and
// after anything that could not be judged.
func TestTheVerdictSaysAnAddressStayedSilent(t *testing.T) {
	silent := "2 of 4 address(es) accepted a connection, across 2 IPv4 and 2 IPv6 - the 2 IPv6 did not answer within 10 s, so a program that tries them first waits that long before it moves on"
	ending := "the server's certificate CN=partner.test expires on 2026-12-11, in 10 days, with less than a quarter of its validity left - " + EndingClose
	tcpWarns := row(layer.TCP, status.Warn, silent)
	trusted := row(layer.TrustMatrix, status.Pass, "", storeTrusting("curl"))
	noStore := row(layer.TrustMatrix, status.Unknown, "none of the 1 store(s) found could be assessed",
		storeUndetermined(RuntimeSystemStore, "ubuntu", noBundle))
	run := func(tcp, tls, trust LayerResult) []LayerResult {
		return []LayerResult{pass(layer.Context), pass(layer.Resolution), pass(layer.Proxy), tcp, tls, trust}
	}
	for _, c := range []struct {
		name  string
		rows  []LayerResult
		about layer.ID
		want  string
	}{
		{"an address silent beside ones that connected: L3's line",
			run(tcpWarns, pass(layer.TLS), trusted), layer.TCP,
			"Everything assessed passed, but " + silent + ". Warnings in 1 of 6 diagnostic layers."},
		{"and a certificate ending soon: L3 first, in layer order",
			run(tcpWarns, timedTLS(status.Warn, ending), trusted), layer.TCP,
			"Everything assessed passed, but " + silent + ". Warnings in 2 of 6 diagnostic layers."},
		{"and the platform with no store: the store's but first",
			run(tcpWarns, pass(layer.TLS), noStore), layer.TrustMatrix,
			"Everything assessed passed, but system-store ubuntu could not be assessed: " + noBundle + ". Warnings in 1 of 6 diagnostic layers. 1 of 6 diagnostic layers could not be assessed."},
		{"an L3 warning with no line names nothing",
			run(row(layer.TCP, status.Warn, ""), pass(layer.TLS), trusted), noLayer,
			"Everything assessed passed. Warnings in 1 of 6 diagnostic layers."},
		{"an L3 that passes with a line about a missing route says nothing more",
			run(row(layer.TCP, status.Pass, "2 of 4 address(es) accepted a connection, across 2 IPv4 and 2 IPv6 - the network reported no route to the 2 IPv6"), pass(layer.TLS), trusted), noLayer,
			everythingPassed},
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
