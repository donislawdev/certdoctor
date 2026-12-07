package tcp

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// WHAT THE LINE SAYS ABOUT THE ADDRESSES THAT DID NOT CONNECT - ADR158, decided
// by the owner on 2026-12-01. The rows name each address's outcome, and the line
// used to count only - "none of the 4 address(es) this name resolved to accepted
// a connection" over two IPv4 addresses that stayed silent for ten seconds and
// two IPv6 addresses this machine had no route to, measured on example.com port
// 81. The verdict quotes this line when the layer fails, so the count alone sent
// a reader to the server for what was, half of it, this machine's own network.
//
// THE LINE NAMES THE KIND, NEVER AN ADDRESS. Families and counts only, the rule
// familyNote keeps: the line goes through masking like everything else, and a
// sentence built out of counts cannot leak an address.

// unconnected is the order the line names the ways an address did not connect:
// silence first, because it is the one that costs a program its time, then what
// the network answered, then this run's own limits.
var unconnected = [...]report.ConnectOutcome{
	report.OutcomeTimeout, report.OutcomeUnreachable, report.OutcomeRefused, report.OutcomeReset,
	report.OutcomeNotAttempted, report.OutcomeRefusedByRule,
}

// group is the addresses that ended one way.
type group struct {
	n, four, six int
	// shortest is the shortest wait among them, in milliseconds. A silence is
	// said with it, because every address in the group waited at least that long
	// - the layer's own budget can cut one short of the per-address cap.
	shortest int64
}

// seen is what the attempts came to, as the line needs it.
type seen struct {
	port      int
	total     int
	four, six int
	groups    map[report.ConnectOutcome]*group
	// given says the target was an address rather than a name - L1's fact,
	// handed across the seam (ADR162).
	given bool
}

// seenIn folds the rows of one walk. The families are counted over the
// addresses, as familyNote counts them, so a row and the line cannot disagree
// about which family an address belongs to.
func seenIn(findings []report.Finding, addresses []string, port int, given bool) seen {
	s := seen{port: port, total: len(addresses), groups: map[report.ConnectOutcome]*group{}, given: given}
	s.four, s.six = families(addresses)
	for _, f := range findings {
		row := f.TCPConnect
		if row == nil || row.Outcome == report.OutcomeConnected {
			continue
		}
		g := s.groups[row.Outcome]
		if g == nil {
			g = &group{shortest: row.DurationMS}
			s.groups[row.Outcome] = g
		}
		g.n++
		g.shortest = min(g.shortest, row.DurationMS)
		four, six := families([]string{row.Address})
		g.four += four
		g.six += six
	}
	return s
}

// silent says whether some address did not answer at all - the layer's warning
// when another one connected. A program trying addresses one after another
// waits on a silent one for its whole timeout before it moves on, which is the
// "hangs, then works" class PLAN.md names. No route and a refusal come back at
// once, so they stay in the line and leave the status alone - ADR4.
func (s seen) silent() bool { return s.groups[report.OutcomeTimeout] != nil }

// grade is the status of a walk where some address connected: a warning when
// another stayed silent - ADR158, decided by the owner - and a pass otherwise.
func (s seen) grade() status.Status {
	if s.silent() {
		return status.Warn
	}
	return status.Pass
}

// failed is the line over a walk where no address connected.
//
// THE FAMILIES STAND BEFORE THE COLON ONLY WHEN A GROUP MIXES THEM. Otherwise
// every group already says which family it is, or there is one family.
func (s seen) failed() string {
	note := ""
	for _, g := range s.groups {
		if g.four > 0 && g.six > 0 {
			note = s.familyNote()
		}
	}
	return fmt.Sprintf("%s%s: %s%s", s.subject(), note, s.clauses(false), s.cause())
}

// subject is what the failed line is about.
//
// A TARGET GIVEN AS AN ADDRESS RESOLVED TO NOTHING - ADR162, decided by the
// owner on 2026-12-07. Measured on https://127.0.0.1:1, the line read "none of
// the 1 address(es) this name resolved to", about a name nobody typed. The fact
// comes from L1, which owns the rule that recognises an address (ADR62), so this
// layer does not keep a second copy of it. A single address is the only shape a
// literal resolves to, and the count is kept for anything else.
func (s seen) subject() string {
	if s.given && s.total == 1 {
		return "the address given as the target did not accept a connection"
	}
	return fmt.Sprintf("none of the %d address(es) this name resolved to accepted a connection", s.total)
}

// passed is the line over a walk where some address connected, with what
// happened to the others after a dash, and the cost of a silence said with it.
func (s seen) passed(reached int) string {
	line := fmt.Sprintf("%d of %d address(es) accepted a connection%s", reached, s.total, s.familyNote())
	if len(s.groups) == 0 {
		return line
	}
	return line + " - " + s.clauses(s.silent())
}

// clauses names every group, in the order of unconnected.
func (s seen) clauses(warns bool) string {
	var parts []string
	for _, o := range unconnected {
		if g := s.groups[o]; g != nil {
			parts = append(parts, s.clause(o, g, warns))
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + ", and " + parts[1]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1]
}

// clause is one group in words.
func (s seen) clause(o report.ConnectOutcome, g *group, warns bool) string {
	who := s.who(g)
	switch o {
	case report.OutcomeTimeout:
		said := who + " did not answer"
		if g.n == s.total {
			said = silenceOfAll(g.n)
		}
		said += " " + waited(g.shortest)
		if warns {
			said += ", so a program that tries " + pronoun(g.n) + " first waits that long before it moves on"
		}
		return said
	case report.OutcomeUnreachable:
		if g.n == s.total && g.n > 1 {
			who = "any of them"
		}
		return "the network reported no route to " + who + s.allOf(g)
	case report.OutcomeRefused:
		return who + " refused the connection"
	case report.OutcomeNotAttempted:
		return "this layer ran out of its own time before it tried " + who
	case report.OutcomeRefusedByRule:
		return "this run's own rule about where it may connect refused " + who
	case report.OutcomeReset, report.OutcomeConnected:
		// connected never reaches a group, and reset is the default below
	}
	return who + " reset the connection"
}

// who names a group: by its count, by its family when the walk tried two and
// the group is one of them, or as the whole walk.
func (s seen) who(g *group) string {
	two := s.four > 0 && s.six > 0
	switch {
	case g.n == s.total && g.n == 1:
		return "it"
	case g.n == s.total && g.n == 2:
		return "both"
	case g.n == s.total:
		return fmt.Sprintf("all %d", g.n)
	case two && g.six == 0 && g.four == g.n:
		return ofFamily(g.n, s.four, "IPv4")
	case two && g.four == 0 && g.six == g.n:
		return ofFamily(g.n, s.six, "IPv6")
	}
	return fmt.Sprintf("%d of them", g.n)
}

// allOf is the family of a whole walk with no route, said when the walk tried
// one family - the fact the cause below rests on.
func (s seen) allOf(g *group) string {
	if g.n != s.total || (s.four > 0 && s.six > 0) || s.four+s.six != s.total {
		return ""
	}
	family := "IPv4"
	if s.six > 0 {
		family = "IPv6"
	}
	if g.n == 1 {
		return ", an " + family + " address"
	}
	return ", all " + family
}

// cause is the usual reason for a walk where nothing connected, when the
// outcomes point at one - OCENA, not a measurement of this run.
//
//   - a silence: what a firewall dropping the connection looks like. It cannot
//     say whose firewall, and does not.
//   - no route to every address, all IPv6: what a machine without IPv6
//     connectivity gets. Measured 2026-12-01 on ipv6.google.com from a machine
//     with no IPv6 default route - and the same error can come from a router on
//     the way, which is why the line says "usual".
//   - every address refused: something there answered, so the address is
//     reachable and nothing accepts connections on that port.
func (s seen) cause() string {
	g := s.groups
	switch {
	case g[report.OutcomeTimeout] != nil:
		return " - silence is what a firewall dropping the connection looks like"
	case only(g, report.OutcomeUnreachable, s.total) && s.four == 0 && s.six == s.total:
		return " - the usual cause is that this machine has no IPv6 connectivity"
	case only(g, report.OutcomeRefused, s.total) && s.total == 1:
		return fmt.Sprintf(" - the address answers, and nothing there accepts connections on port %d", s.port)
	case only(g, report.OutcomeRefused, s.total):
		return fmt.Sprintf(" - the addresses answer, and nothing there accepts connections on port %d", s.port)
	}
	return ""
}

// familyNote is the families of the walk, when it tried two.
func (s seen) familyNote() string {
	if s.four == 0 || s.six == 0 {
		return ""
	}
	return fmt.Sprintf(", across %d IPv4 and %d IPv6", s.four, s.six)
}

// only says whether every address ended the one way.
func only(groups map[report.ConnectOutcome]*group, o report.ConnectOutcome, total int) bool {
	g := groups[o]
	return g != nil && g.n == total
}

// families counts the IPv4 and the IPv6 addresses. One that does not parse is
// neither, and is still counted in the total by the caller.
func families(addresses []string) (four, six int) {
	for _, address := range addresses {
		parsed, err := netip.ParseAddr(address)
		switch {
		case err != nil:
			continue
		case parsed.Is4():
			four++
		default:
			six++
		}
	}
	return four, six
}

// ofFamily is a group that is all one family.
func ofFamily(n, of int, family string) string {
	if n == of {
		return fmt.Sprintf("the %d %s", n, family)
	}
	return fmt.Sprintf("%d of the %d %s", n, of, family)
}

// waited is how long a silent group waited, at least.
func waited(ms int64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("within %d s", ms/1000)
	case ms > 0:
		return fmt.Sprintf("within %d ms", ms)
	}
	return "before the deadline"
}

// silenceOfAll is a silence of every address the walk tried, which only a walk
// where nothing connected can have.
func silenceOfAll(n int) string {
	switch n {
	case 1:
		return "it did not answer"
	case 2:
		return "neither answered"
	}
	return "none of them answered"
}

// pronoun stands for a group in the clause about what a silence costs.
func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}
