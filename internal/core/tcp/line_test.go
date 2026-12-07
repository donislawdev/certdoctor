package tcp

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// The line about the addresses that did not connect - ADR158. The cases are
// the targets measured on the binary on 2026-12-01 and the shapes around them:
// every group, both families, the whole walk, and the cause the line adds.

// attempt is one row of a walk.
type attempt struct {
	address string
	outcome report.ConnectOutcome
	ms      int64
}

func walk(port int, attempts ...attempt) ([]report.Finding, []string) {
	var findings []report.Finding
	var addresses []string
	for _, a := range attempts {
		addresses = append(addresses, a.address)
		findings = append(findings, report.Finding{Kind: report.FindingTCPConnect,
			TCPConnect: &report.TCPConnect{Address: a.address, Port: port, Outcome: a.outcome, DurationMS: a.ms}})
	}
	return findings, addresses
}

const (
	v4a, v4b = "192.0.2.10", "192.0.2.11"
	v6a, v6b = "2001:db8::10", "2001:db8::11"
)

func TestTheLineNamesHowEachAddressDidNotConnect(t *testing.T) {
	for _, c := range []struct {
		name     string
		port     int
		reached  int
		attempts []attempt
		want     string
	}{
		{"example.com port 81, measured: IPv4 silent, IPv6 without a route", 81, 0,
			[]attempt{{v4a, report.OutcomeTimeout, 10000}, {v4b, report.OutcomeTimeout, 10000},
				{v6a, report.OutcomeUnreachable, 0}, {v6b, report.OutcomeUnreachable, 0}},
			"none of the 4 address(es) this name resolved to accepted a connection: the 2 IPv4 did not answer within 10 s, and the network reported no route to the 2 IPv6 - silence is what a firewall dropping the connection looks like"},
		{"ipv6.google.com, measured: no route to any IPv6 address", 443, 0,
			[]attempt{{v6a, report.OutcomeUnreachable, 9}, {v6b, report.OutcomeUnreachable, 8}},
			"none of the 2 address(es) this name resolved to accepted a connection: the network reported no route to any of them, all IPv6 - the usual cause is that this machine has no IPv6 connectivity"},
		{"no route to one IPv6 address", 443, 0,
			[]attempt{{v6a, report.OutcomeUnreachable, 0}},
			"none of the 1 address(es) this name resolved to accepted a connection: the network reported no route to it, an IPv6 address - the usual cause is that this machine has no IPv6 connectivity"},
		{"no route to every IPv4 address: no cause is offered", 443, 0,
			[]attempt{{v4a, report.OutcomeUnreachable, 0}, {v4b, report.OutcomeUnreachable, 0}},
			"none of the 2 address(es) this name resolved to accepted a connection: the network reported no route to any of them, all IPv4"},
		{"example.com port 443, measured: IPv4 connected, IPv6 without a route", 443, 2,
			[]attempt{{v4a, report.OutcomeConnected, 31}, {v4b, report.OutcomeConnected, 29},
				{v6a, report.OutcomeUnreachable, 0}, {v6b, report.OutcomeUnreachable, 0}},
			"2 of 4 address(es) accepted a connection, across 2 IPv4 and 2 IPv6 - the network reported no route to the 2 IPv6"},
		{"both refused", 81, 0,
			[]attempt{{v4a, report.OutcomeRefused, 2}, {v4b, report.OutcomeRefused, 2}},
			"none of the 2 address(es) this name resolved to accepted a connection: both refused the connection - the addresses answer, and nothing there accepts connections on port 81"},
		{"the one address refused", 443, 0,
			[]attempt{{v4a, report.OutcomeRefused, 2}},
			"none of the 1 address(es) this name resolved to accepted a connection: it refused the connection - the address answers, and nothing there accepts connections on port 443"},
		{"every address silent, across both families: the families before the colon", 443, 0,
			[]attempt{{v4a, report.OutcomeTimeout, 10000}, {v6a, report.OutcomeTimeout, 10000}},
			"none of the 2 address(es) this name resolved to accepted a connection, across 1 IPv4 and 1 IPv6: neither answered within 10 s - silence is what a firewall dropping the connection looks like"},
		{"three silent, one cut short by the layer's budget: the shortest wait is said", 443, 0,
			[]attempt{{v4a, report.OutcomeTimeout, 10000}, {v4b, report.OutcomeTimeout, 7400}, {"192.0.2.12", report.OutcomeTimeout, 10000}},
			"none of the 3 address(es) this name resolved to accepted a connection: none of them answered within 7 s - silence is what a firewall dropping the connection looks like"},
		{"four kinds, part of each family: each named, with the family it is part of", 443, 0,
			[]attempt{{v4a, report.OutcomeTimeout, 3000}, {v4b, report.OutcomeRefused, 1},
				{v6a, report.OutcomeUnreachable, 0}, {v6b, report.OutcomeReset, 1}},
			"none of the 4 address(es) this name resolved to accepted a connection: 1 of the 2 IPv4 did not answer within 3 s, the network reported no route to 1 of the 2 IPv6, 1 of the 2 IPv4 refused the connection, and 1 of the 2 IPv6 reset the connection - silence is what a firewall dropping the connection looks like"},
		{"the IPv6 silent beside IPv4 that connected: what the silence costs", 443, 2,
			[]attempt{{v4a, report.OutcomeConnected, 30}, {v4b, report.OutcomeConnected, 30},
				{v6a, report.OutcomeTimeout, 10000}, {v6b, report.OutcomeTimeout, 10000}},
			"2 of 4 address(es) accepted a connection, across 2 IPv4 and 2 IPv6 - the 2 IPv6 did not answer within 10 s, so a program that tries them first waits that long before it moves on"},
		{"one IPv4 silent beside another that connected", 443, 1,
			[]attempt{{v4a, report.OutcomeConnected, 30}, {v4b, report.OutcomeTimeout, 500}},
			"1 of 2 address(es) accepted a connection - 1 of them did not answer within 500 ms, so a program that tries it first waits that long before it moves on"},
		{"a silence with no wait recorded", 443, 1,
			[]attempt{{v4a, report.OutcomeConnected, 30}, {v4b, report.OutcomeTimeout, 0}},
			"1 of 2 address(es) accepted a connection - 1 of them did not answer before the deadline, so a program that tries it first waits that long before it moves on"},
		{"this run's own limits beside an address that connected", 443, 1,
			[]attempt{{v4a, report.OutcomeConnected, 30}, {v4b, report.OutcomeNotAttempted, 0}, {"192.0.2.12", report.OutcomeRefusedByRule, 0}},
			"1 of 3 address(es) accepted a connection - this layer ran out of its own time before it tried 1 of them, and this run's own rule about where it may connect refused 1 of them"},
		{"every address connected: nothing after the count", 443, 2,
			[]attempt{{v4a, report.OutcomeConnected, 30}, {v6a, report.OutcomeConnected, 30}},
			"2 of 2 address(es) accepted a connection, across 1 IPv4 and 1 IPv6"},
		{"an address that does not parse is not called a family", 443, 0,
			[]attempt{{"not-an-address", report.OutcomeUnreachable, 0}},
			"none of the 1 address(es) this name resolved to accepted a connection: the network reported no route to it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			findings, addresses := walk(c.port, c.attempts...)
			s := seenIn(findings, addresses, c.port, false)
			var got string
			if c.reached > 0 {
				got = s.passed(c.reached)
			} else {
				got = s.failed()
			}
			if got != c.want {
				t.Errorf("\n got %q\nwant %q", got, c.want)
			}
		})
	}
}

// TestATargetGivenAsAnAddressIsNotCalledAName is ADR162's third decision: a
// target given as an address resolved to nothing, so the line about it failing
// names the address the person gave rather than a name nobody typed. It runs
// through Ask, so what is tested is the layer reading L1's fact - nil included.
func TestATargetGivenAsAnAddressIsNotCalledAName(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	const refusedHere = "it refused the connection - the address answers, and nothing there accepts connections on port 443"
	for _, c := range []struct {
		name      string
		given     func() bool
		addresses []string
		want      string
	}{
		{"https://127.0.0.1:1, measured: the address given", yes, []string{"127.0.0.1"},
			"the address given as the target did not accept a connection: " + refusedHere},
		{"a name that resolved to one address keeps its wording", no, []string{v4a},
			"none of the 1 address(es) this name resolved to accepted a connection: " + refusedHere},
		{"no fact from L1 reads as a name", nil, []string{v4a},
			"none of the 1 address(es) this name resolved to accepted a connection: " + refusedHere},
		{"more than one address keeps the count, whatever the fact says", yes, []string{v4a, v4b},
			"none of the 2 address(es) this name resolved to accepted a connection: both refused the connection - the addresses answer, and nothing there accepts connections on port 443"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := workingInput(connectFailing(ErrRefused))
			in.Addresses = func() []string { return c.addresses }
			in.GivenAsAddress = c.given
			got := Ask(context.Background(), in)
			if got.Status != status.Fail || got.Detail != c.want {
				t.Errorf("\n got %s %q\nwant FAIL %q", got.Status, got.Detail, c.want)
			}
		})
	}
}

// TestASilentAddressBesideOneThatConnectedWarns is the status half of ADR158: a
// silence beside a connection warns, a missing route or a refusal does not,
// because those come back at once and a program moves on.
func TestASilentAddressBesideOneThatConnectedWarns(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want status.Status
	}{
		{"the IPv6 address is silent", ErrTimeout, status.Warn},
		{"the IPv6 address has no route", ErrUnreachable, status.Pass},
		{"the IPv6 address refuses", ErrRefused, status.Pass},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := workingInput(func(_ context.Context, address string, _ int) (io.Closer, error) {
				if strings.Contains(address, ":") {
					return nil, c.err
				}
				return &closer{}, nil
			})
			in.Addresses = func() []string { return []string{v4a, v6a} }
			got := Ask(context.Background(), in)
			if got.Status != c.want {
				t.Errorf("the layer is %s, want %s: %q", got.Status, c.want, got.Detail)
			}
			if !strings.HasPrefix(got.Detail, "1 of 2 address(es) accepted a connection, across 1 IPv4 and 1 IPv6 - ") {
				t.Errorf("the line does not say what happened to the other address: %q", got.Detail)
			}
		})
	}
}
