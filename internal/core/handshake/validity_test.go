package handshake

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// What the certificates the server sent say against this machine's clock -
// ADR157. The rule is judged in timingOf, and these tests hold it at both ends
// of every boundary, so a rule moved by one second or one share fails a case.

// b2Clock is the clock of the tests below: a morning, so a moment on the same
// day can fall before it and after it.
var b2Clock = time.Date(2026, 12, 1, 10, 42, 0, 0, time.UTC)

func clockAt(now time.Time) func() time.Time { return func() time.Time { return now } }

// valid gives a certificate its validity.
func valid(c Certificate, from, until time.Time) Certificate {
	c.NotBefore, c.NotAfter = from, until
	return c
}

// onClock is a working input for one address presenting chain, with the name
// covered, read at now.
func onClock(chain []Certificate, now time.Time) Input {
	in := workingInput(presenting(chain, NameCovered))
	in.Now = clockAt(now)
	return in
}

// withLeaf is the complete chain of the other tests with its leaf valid from
// from until until, and its intermediate valid for years around both.
func withLeaf(from, until time.Time) []Certificate {
	chain := completeChain("aa")
	chain[0] = valid(chain[0], from, until)
	chain[1] = valid(chain[1], time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC))
	return chain
}

func TestTheClockIsReadTheWayGoReadsIt(t *testing.T) {
	year := valid(Certificate{}, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	days := func(n float64) time.Duration { return time.Duration(n * float64(24*time.Hour)) }
	lasting := func(d time.Duration) Certificate { return valid(Certificate{}, start, start.Add(d)) }
	inverted := valid(Certificate{}, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	for _, c := range []struct {
		name string
		c    Certificate
		now  time.Time
		want timing
	}{
		{"a second before the start", year, year.NotBefore.Add(-time.Second), early},
		{"the start itself, which Go counts as valid", year, year.NotBefore, inTime},
		{"a year's certificate an hour more than 30 days before its end: the cap", year, year.NotAfter.Add(-days(30) - time.Hour), inTime},
		{"a year's certificate an hour less than 30 days before its end", year, year.NotAfter.Add(-days(30) + time.Hour), ending},
		{"the end itself, which Go still counts as valid", year, year.NotAfter, ending},
		{"a second after the end", year, year.NotAfter.Add(time.Second), ended},
		{"a 160-hour certificate with 41 hours left: a quarter is 40", lasting(160 * time.Hour), start.Add(119 * time.Hour), inTime},
		{"a 160-hour certificate with 39 hours left", lasting(160 * time.Hour), start.Add(121 * time.Hour), ending},
		{"a 90-day certificate with 23 days left: a quarter is 22.5", lasting(days(90)), start.Add(days(67)), inTime},
		{"a 90-day certificate with 22 days left", lasting(days(90)), start.Add(days(68)), ending},
		{"a 47-day certificate with 12 days left: a quarter is 11.75", lasting(days(47)), start.Add(days(35)), inTime},
		{"a 47-day certificate with 11 days left", lasting(days(47)), start.Add(days(36)), ending},
		{"an end before the start, read between the two", inverted, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), early},
		{"an end before the start, read after both", inverted, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), ended},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := timingOf(c.c, c.now); got != c.want {
				t.Errorf("timing %d, want %d", got, c.want)
			}
		})
	}
}

func TestALeafPastItsEndFailsTheLayerWithTheDateAndTheClock(t *testing.T) {
	got := Ask(context.Background(), onClock(withLeaf(time.Date(2015, 4, 9, 0, 0, 0, 0, time.UTC),
		time.Date(2015, 4, 12, 23, 59, 59, 0, time.UTC)), b2Clock))

	want := "the server's certificate CN=partner.test expired on 2015-04-12 - this machine's clock reads 2026-12-01 (UTC)"
	if got.Status != status.Fail || got.Detail != want {
		t.Errorf("got %s %q\nwant fail %q", got.Status, got.Detail, want)
	}
	// L5 IS HANDED THE CHAIN AS BEFORE: whether a store builds a path is still
	// its own question, and the matrix shows every store refusing it.
	if !got.ChainWhole || got.Leaf == nil {
		t.Errorf("the seam to L5 changed: whole %v, leaf %v", got.ChainWhole, got.Leaf)
	}
	if !strings.HasSuffix(got.Findings[0].Summary, ", and its certificate expired on 2015-04-12") {
		t.Errorf("the row's own sentence does not say it: %q", got.Findings[0].Summary)
	}
}

func TestALeafNotValidYetPointsAtTheClock(t *testing.T) {
	got := Ask(context.Background(), onClock(withLeaf(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)), b2Clock))

	want := "the server's certificate CN=partner.test is valid only from 2027-03-01, and this machine's clock reads " +
		"2026-12-01 (UTC) - a clock behind the real date is the usual cause"
	if got.Status != status.Fail || got.Detail != want {
		t.Errorf("got %s %q\nwant fail %q", got.Status, got.Detail, want)
	}
}

// TestADateOnTheClocksOwnDayCarriesTheTimeOfDay: two equal dates in one
// sentence would say nothing about which came first.
func TestADateOnTheClocksOwnDayCarriesTheTimeOfDay(t *testing.T) {
	got := Ask(context.Background(), onClock(withLeaf(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)), b2Clock))

	want := "the server's certificate CN=partner.test expired on 2026-12-01 08:00 UTC - this machine's clock reads 2026-12-01 10:42 UTC"
	if got.Detail != want {
		t.Errorf("got %q\nwant %q", got.Detail, want)
	}
}

// TestACertificateAfterTheLeafPastItsEndIsAWarning: a client can build its path
// around it, so the stores decide - and the line opens with the clause the
// verdict recognises it by.
func TestACertificateAfterTheLeafPastItsEndIsAWarning(t *testing.T) {
	chain := withLeaf(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC))
	ended := time.Date(2025, 9, 15, 16, 0, 0, 0, time.UTC)
	chain[1] = valid(chain[1], time.Date(2020, 9, 15, 0, 0, 0, 0, time.UTC), ended)
	got := Ask(context.Background(), onClock(chain, b2Clock))

	want := report.SentExpired("CN=testbed intermediate", ended, false) +
		" - this machine's clock reads 2026-12-01 (UTC), and a client that builds its path through it refuses the connection"
	if got.Status != status.Warn || got.Detail != want {
		t.Errorf("got %s %q\nwant warn %q", got.Status, got.Detail, want)
	}
	if strings.Contains(got.Findings[0].Summary, "expired") {
		t.Errorf("the row speaks about its leaf, which is valid: %q", got.Findings[0].Summary)
	}
}

// TestARootSentAlongIsNotJudged: a client takes its anchor from its own store,
// never from the wire, so the date of a copy the server sent decides nothing.
func TestARootSentAlongIsNotJudged(t *testing.T) {
	chain := withLeaf(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC))
	root := valid(certAt("CN=testbed root", "CN=testbed root", "root", true),
		time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2020, 5, 30, 0, 0, 0, 0, time.UTC))
	got := Ask(context.Background(), onClock(append(chain, root), b2Clock))

	if got.Status != status.Pass {
		t.Errorf("a root sent along past its end left L4 at %s: %q", got.Status, got.Detail)
	}
}

func TestAnEndingCertificateIsAWarningWithTheTimeLeft(t *testing.T) {
	for _, c := range []struct {
		name  string
		until time.Time
		want  string
		row   string
	}{
		{"twenty days", time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
			"the server's certificate CN=partner.test expires on 2026-12-21, in 20 days, with less than a quarter of its validity left - after that date clients refuse it",
			", and its certificate expires on 2026-12-21"},
		{"ten dates away, an hour short of ten whole days: the dates are counted", time.Date(2026, 12, 11, 9, 42, 0, 0, time.UTC),
			"the server's certificate CN=partner.test expires on 2026-12-11, in 10 days, with less than a quarter of its validity left - after that date clients refuse it",
			", and its certificate expires on 2026-12-11"},
		{"one day", time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
			"the server's certificate CN=partner.test expires on 2026-12-02, in 1 day, with less than a quarter of its validity left - after that date clients refuse it",
			", and its certificate expires on 2026-12-02"},
		{"hours, past midnight", time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC),
			"the server's certificate CN=partner.test expires on 2026-12-02 03:00 UTC, in less than a day, with less than a quarter of its validity left - after that date clients refuse it",
			", and its certificate expires on 2026-12-02 03:00 UTC"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Ask(context.Background(), onClock(withLeaf(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), c.until), b2Clock))
			if got.Status != status.Warn || got.Detail != c.want {
				t.Errorf("got %s %q\nwant warn %q", got.Status, got.Detail, c.want)
			}
			if !strings.HasSuffix(got.Findings[0].Summary, c.row) {
				t.Errorf("the row's own sentence does not say it: %q", got.Findings[0].Summary)
			}
		})
	}
}

// TestALeafPastItsEndOnOneAddressOfTwoIsCounted: the sentence must not say
// "the server's certificate" about an address that presented a valid one.
func TestALeafPastItsEndOnOneAddressOfTwoIsCounted(t *testing.T) {
	fresh := withLeaf(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC))
	stale := withLeaf(time.Date(2025, 9, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC))
	stale[0].Subject, stale[0].FingerprintSHA256 = "CN=old.partner.test", "bb"
	in := onClock(nil, b2Clock)
	in.Shake = func(_ context.Context, address string, _ int, _ string) (Presented, error) {
		if address == "192.0.2.11" {
			return Presented{Completed: true, Version: "TLS 1.3", Chain: stale, Name: NameCovered}, nil
		}
		return Presented{Completed: true, Version: "TLS 1.3", Chain: fresh, Name: NameCovered}, nil
	}
	in.Addresses = func() []string { return []string{"192.0.2.10", "192.0.2.11"} }
	got := Ask(context.Background(), in)

	want := "the certificate 1 of 2 address(es) presented, CN=old.partner.test, expired on 2026-11-03 - this machine's clock reads 2026-12-01 (UTC)"
	if got.Status != status.Fail || got.Detail != want {
		t.Errorf("got %s %q\nwant fail %q", got.Status, got.Detail, want)
	}
	if strings.Contains(got.Findings[0].Summary, "expired") || !strings.HasSuffix(got.Findings[1].Summary, "expired on 2026-11-03") {
		t.Errorf("each row does not speak for its own leaf: %q / %q", got.Findings[0].Summary, got.Findings[1].Summary)
	}
}

// TestTheClockKeepsItsPlaceInTheLine is the order in shape.detail: a name that
// does not fit before a leaf past its end, which comes before a missing issuer,
// and every other warning before one about an end still ahead.
func TestTheClockKeepsItsPlaceInTheLine(t *testing.T) {
	past := withLeaf(time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2015, 4, 12, 0, 0, 0, 0, time.UTC))
	soon := withLeaf(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC))
	alone := func(chain []Certificate) []Certificate {
		leaf := chain[0]
		leaf.IssuerSent = false
		return []Certificate{leaf}
	}
	for _, c := range []struct {
		name  string
		chain []Certificate
		match NameMatch
		opens string
	}{
		{"a name that does not fit, on a leaf past its end", past, NameNotCovered, "the server presented a certificate"},
		{"a leaf past its end, without its issuer", alone(past), NameCovered, "the server's certificate CN=partner.test expired"},
		{"an ending leaf, without its issuer", alone(soon), NameCovered, "the server presented 1 certificate(s) and did not send"},
		{"an ending leaf, named only in its common name", soon, NameInCommonNameOnly, "the server presented a certificate with no subjectAltName"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := workingInput(presenting(c.chain, c.match))
			in.Now = clockAt(b2Clock)
			got := Ask(context.Background(), in)
			if !strings.HasPrefix(got.Detail, c.opens) {
				t.Errorf("the line opens %q, want %q", got.Detail, c.opens)
			}
			// The verdict knows the ending line by its close alone, so no other
			// line may end with it - least of all one over an ending leaf.
			if strings.HasSuffix(got.Detail, report.EndingClose) {
				t.Errorf("a line that is not the ending one closes with report.EndingClose: %q", got.Detail)
			}
		})
	}
}
