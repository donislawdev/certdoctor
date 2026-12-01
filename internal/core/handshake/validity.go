package handshake

import (
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// WHEN A CERTIFICATE COUNTS AS ENDING - ADR157, decided by the owner on
// 2026-12-01: less than a quarter of its validity left, and never earlier than
// thirty days before its end.
//
// A SHARE RATHER THAN A FIXED NUMBER OF DAYS, because the lifetimes differ by a
// factor of sixty and are shrinking. Read 2026-12-01: Let's Encrypt issues
// certificates valid for 160 hours since 2026-01-15
// (https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability), and
// the CA/Browser Forum ballot SC-081 caps public certificates at 200 days from
// 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15 - a fixed
// thirty days would warn about every healthy six-day certificate for its whole
// life.
//
// A QUARTER, PAST THE POINT RENEWAL NORMALLY HAPPENS. Certbot 4.0 renews with a
// third of the lifetime left, or half below ten days
// (https://community.letsencrypt.org/t/certbot-4-0-0-released/236108, read
// 2026-12-01), so a certificate still served with a quarter left missed its
// renewal rather than waiting for it. OCENA, not a source: that a quarter is
// the right margin is the owner's call, not a measurement.
const (
	endingShare  = 4
	endingAtMost = 30 * 24 * time.Hour
)

// timing is where one certificate stands against this machine's clock.
type timing int

const (
	inTime timing = iota
	// ended - past the end of its validity.
	ended
	// early - before the start of its validity, which on a certificate issued
	// recently is a clock behind the real date far more often than a server
	// sending a certificate from the future.
	early
	// ending - valid, with less left than the share above.
	ending
)

// timingOf judges one certificate the way crypto/x509 does - before NotBefore
// or after NotAfter, both ends inside - so this layer and every store judged by
// Go agree about the same second (x509.go, isValid, Go 1.27).
//
// A certificate whose end comes before its start is never valid, and lands in
// ended or early by the same two comparisons: no division by its lifetime is
// reached for it.
func timingOf(c Certificate, now time.Time) timing {
	switch {
	case now.Before(c.NotBefore):
		return early
	case now.After(c.NotAfter):
		return ended
	case c.NotAfter.Sub(now) < min(c.NotAfter.Sub(c.NotBefore)/endingShare, endingAtMost):
		return ending
	}
	return inTime
}

// quoted is the one certificate a sentence names, and where it stands.
type quoted struct {
	c  *Certificate
	at timing
}

// offer keeps the first certificate that is not in time, and lets one outside
// its validity take the place of one that is only ending: a certificate clients
// refuse now is said before one they will refuse later.
func (q *quoted) offer(c *Certificate, at timing) {
	if at == inTime {
		return
	}
	if q.c == nil || (q.at == ending && at != ending) {
		q.c, q.at = c, at
	}
}

// timeTally is what the certificates of every completed address said against
// this machine's clock - ADR157.
//
// EVERY ADDRESS'S LEAF IS ASKED, the way every leaf is asked about the name:
// one path handing out a certificate that ended is exactly what a client on that
// path will refuse. The certificates after the leaf are asked on the chain the
// report shows, which is the chain L5 judges, so the verdict quoting this layer
// beside the stores' count speaks about one chain.
type timeTally struct {
	now time.Time
	// withLeaf counts the addresses that presented a leaf, so a sentence can say
	// "1 of 2" rather than claiming every address did the same.
	withLeaf int
	// leaves counts the leaves in each timing.
	leaves [ending + 1]int
	leaf   quoted
	// sent is the first certificate after the carrier's leaf that is not in
	// time. A certificate that signed itself is passed over: a root sent along
	// is one no client takes from the wire, since each holds its own copy.
	sent quoted
}

// count records one completed address.
func (t *timeTally) count(shown Presented, carrier bool) {
	if len(shown.Chain) == 0 {
		return
	}
	t.withLeaf++
	at := timingOf(shown.Chain[0], t.now)
	t.leaves[at]++
	t.leaf.offer(&shown.Chain[0], at)
	if !carrier {
		return
	}
	for i := 1; i < len(shown.Chain); i++ {
		if !shown.Chain[i].SelfSigned {
			t.sent.offer(&shown.Chain[i], timingOf(shown.Chain[i], t.now))
		}
	}
}

// outside says whether a certificate in this timing is one clients refuse now.
func outside(at timing) bool { return at == ended || at == early }

// leafOutside says whether some address presented a leaf clients refuse now -
// the layer's failure.
func (t timeTally) leafOutside() bool { return outside(t.leaf.at) }

// sentOutside says whether the carrier's chain holds a certificate after the
// leaf that clients refuse now - a warning, because a client can build its path
// around it.
func (t timeTally) sentOutside() bool { return outside(t.sent.at) }

// isEnding says whether a certificate this tally quotes is ending. The line
// asks it after both questions above, so it speaks only when nothing is
// outside its validity.
func (t timeTally) isEnding() bool { return t.leaf.at == ending || t.sent.at == ending }

// clockBehind is what a validity that has not started usually means.
const clockBehind = "a clock behind the real date is the usual cause"

// leafDetail is the layer's line over a leaf clients refuse now.
//
// IT GIVES THE CLOCK'S READING BESIDE THE DATE - ADR157, decided by the owner.
// "Expired" and "not valid yet" are both measured against this machine's clock,
// and this program has no other source of time to compare it with - inviolable
// rule 16 - so the reading is what lets a person see a clock set to the wrong
// year, which PLAN.md asked of L0.
func (t timeTally) leafDetail() string {
	c, at := t.leaf.c, t.leaf.at
	who := t.leafWho(at)
	if at == ended {
		precise := sameDay(c.NotAfter, t.now)
		return fmt.Sprintf("%s expired on %s - %s", who, report.When(c.NotAfter, precise), clockReads(t.now, precise))
	}
	precise := sameDay(c.NotBefore, t.now)
	return fmt.Sprintf("%s is valid only from %s, and %s - %s", who, report.When(c.NotBefore, precise),
		clockReads(t.now, precise), clockBehind)
}

// sentDetail is the layer's line over a certificate after the leaf that clients
// refuse now. It opens with the clause report.SentExpired builds, which is how
// the verdict knows it.
func (t timeTally) sentDetail() string {
	c := t.sent.c
	if t.sent.at == ended {
		precise := sameDay(c.NotAfter, t.now)
		return report.SentExpired(c.Subject, c.NotAfter, precise) + " - " + clockReads(t.now, precise) +
			", and a client that builds its path through it refuses the connection"
	}
	precise := sameDay(c.NotBefore, t.now)
	return report.SentNotYetValid(c.Subject, c.NotBefore, precise) + ", and " + clockReads(t.now, precise) +
		" - a client that builds its path through it refuses the connection, and " + clockBehind
}

// endingDetail is the layer's line over a certificate that is still valid and
// ending. A leaf is named before a certificate after it. It closes with
// report.EndingClose, which is how the verdict knows it.
func (t timeTally) endingDetail() string {
	q, who := t.leaf, ""
	if q.at == ending {
		who = t.leafWho(ending)
	} else {
		q = t.sent
		who = q.c.Subject + ", which the server sent,"
	}
	return fmt.Sprintf("%s expires on %s, %s, with less than a quarter of its validity left - %s",
		who, report.When(q.c.NotAfter, preciseEnd(q.c.NotAfter, t.now)), inDays(q.c.NotAfter, t.now), report.EndingClose)
}

// preciseEnd says whether an end still ahead is written with its time of day:
// on the clock's own date, and also when less than a day is left, where the
// date alone could be tomorrow's and read as a whole day more.
func preciseEnd(end, now time.Time) bool { return sameDay(end, now) || end.Sub(now) < 24*time.Hour }

// leafWho is how a sentence names the leaf it quotes: as the server's when
// every address presented one in the same timing, and by its count otherwise.
func (t timeTally) leafWho(at timing) string {
	if affected := t.leaves[at]; affected < t.withLeaf {
		return fmt.Sprintf("the certificate %d of %d address(es) presented, %s,", affected, t.withLeaf, t.leaf.c.Subject)
	}
	return "the server's certificate " + t.leaf.c.Subject
}

// timeClause is what one row adds to its own summary when its leaf is not in
// time, so every surface printing summaries shows which address it was - the
// same reason nameClause exists. Silent when the leaf is in time.
func timeClause(chain []Certificate, now time.Time) string {
	if len(chain) == 0 {
		return ""
	}
	c := chain[0]
	switch timingOf(c, now) {
	case ended:
		return ", and its certificate expired on " + report.When(c.NotAfter, sameDay(c.NotAfter, now))
	case early:
		return ", and its certificate is valid only from " + report.When(c.NotBefore, sameDay(c.NotBefore, now))
	case ending:
		return ", and its certificate expires on " + report.When(c.NotAfter, preciseEnd(c.NotAfter, now))
	case inTime:
		// nothing to add about time
	}
	return ""
}

// clockReads is the clause giving this machine's clock. The date alone carries
// its zone in brackets, so a reader does not take it for a local date.
func clockReads(now time.Time, precise bool) string {
	if precise {
		return "this machine's clock reads " + report.When(now, true)
	}
	return "this machine's clock reads " + report.When(now, false) + " (UTC)"
}

// sameDay says whether two moments fall on one UTC date, when a sentence giving
// both as dates would print the same date twice.
func sameDay(a, b time.Time) bool { return report.When(a, false) == report.When(b, false) }

// inDays is how long is left until end: less than a day, or the number of
// dates between the clock's and end's.
//
// DATES, NOT WHOLE DAYS LEFT. The sentence prints end's date beside it and the
// report prints the clock, and a reader subtracts the two: measured on the
// binary 2026-12-01, an end ten dates away with 9 days and 23 hours left read
// "in 9 days". Below a day the date is printed with its time of day, so the
// count gives way to "less than a day" there.
func inDays(end, now time.Time) string {
	if end.Sub(now) < 24*time.Hour {
		return "in less than a day"
	}
	date := func(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
	if days := int(date(end).Sub(date(now)) / (24 * time.Hour)); days != 1 {
		return fmt.Sprintf("in %d days", days)
	}
	return "in 1 day"
}
