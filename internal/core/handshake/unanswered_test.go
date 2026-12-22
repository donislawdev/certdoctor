package handshake

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

const (
	firstAddress  = "192.0.2.10"
	secondAddress = "192.0.2.11"
)

// askTwo runs the layer over two addresses, each failing the way it is told.
func askTwo(first, second error) Result {
	in := workingInput(shakeBy(map[string]error{firstAddress: first, secondAddress: second}))
	in.Addresses = func() []string { return []string{firstAddress, secondAddress} }
	in.Port = 8443
	return Ask(context.Background(), in)
}

// TestTheLineNamesWhatAnswered is ADR181: a layer where nothing completed says
// what is there, and stays a failure.
func TestTheLineNamesWhatAnswered(t *testing.T) {
	const generic = "none of the 2 address(es) completed a TLS handshake"
	http, other := NotTLS{PlainHTTP: true}, NotTLS{}
	long, short := Silent{Waited: 10 * time.Second}, Silent{Waited: 400 * time.Millisecond}
	for _, c := range []struct {
		name          string
		first, second error
		want          string
	}{
		{"plain HTTP on both", http, http,
			"2 of 2 address(es) answered the TLS handshake on port 8443 with something that is not TLS and looks like plain HTTP - " +
				"the URL may need http:// instead of https://, or another port"},
		{"another protocol", other, other,
			"2 of 2 address(es) answered the TLS handshake on port 8443 with something that is not TLS - " +
				"check the port: a service that does not start with TLS, such as mail or SSH, answers this way"},
		// http:// is no advice for the address that did not answer in HTTP.
		{"one HTTP and one that is neither", http, other,
			"2 of 2 address(es) answered the TLS handshake on port 8443 with something that is not TLS - " +
				"check the port: a service that does not start with TLS, such as mail or SSH, answers this way"},
		{"a silence, said with the shortest wait", long, short,
			"2 of 2 address(es) accepted the connection on port 8443 and sent nothing back to the TLS handshake within 400 ms - " +
				"a server that is stuck and a firewall that drops the handshake look the same from here"},
		{"an answer beside a silence", long, http,
			"1 of 2 address(es) answered the TLS handshake on port 8443 with something that is not TLS and looks like plain HTTP - " +
				"the URL may need http:// instead of https://, or another port"},
		// The canary: a refusal and a handshake that stopped name no cause, and
		// neither may borrow one.
		{"a refusal beside a handshake that stopped", ErrRejected, ErrTimeout, generic},
	} {
		got := askTwo(c.first, c.second)
		if got.Status != status.Fail || got.Detail != c.want {
			t.Errorf("%s: %s\n got: %s\nwant: %s", c.name, got.Status, got.Detail, c.want)
		}
	}
}

// TestAnAddressNobodyHeardStillLeavesTheLayerOpen: naming a cause does not
// outrank ADR58 - a run that was refused by its own rule on one address knows
// nothing about that server.
func TestAnAddressNobodyHeardStillLeavesTheLayerOpen(t *testing.T) {
	for _, blamable := range []error{NotTLS{PlainHTTP: true}, Silent{Waited: time.Second}} {
		if got := askTwo(blamable, ErrRefusedByRule); got.Status != status.Unknown {
			t.Errorf("%v beside an address this run may not reach left the layer at %s: %s", blamable, got.Status, got.Detail)
		}
	}
}

// TestARowSaysWhichSilenceItWas: the row of each address carries its own words,
// and "nothing answered" stands only where nothing did.
func TestARowSaysWhichSilenceItWas(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{NotTLS{PlainHTTP: true}, "the server answered the TLS handshake with something that is not TLS, and it looks like plain HTTP"},
		{NotTLS{}, "the server answered the TLS handshake with something that is not TLS"},
		// The connection took the rest of a limit of 10 s.
		{Silent{Waited: 9960 * time.Millisecond}, "the connection opened, and nothing answered the TLS handshake within 10 s"},
		{Silent{Waited: 1400 * time.Millisecond}, "the connection opened, and nothing answered the TLS handshake within 1 s"},
		{Silent{Waited: 298 * time.Millisecond}, "the connection opened, and nothing answered the TLS handshake within 300 ms"},
		{Silent{}, "the connection opened, and nothing answered the TLS handshake before the deadline"},
		{ErrTimeout, "the TLS handshake did not finish before the deadline"},
	} {
		rows := rowsOf(askTwo(c.err, ErrRejected))
		if len(rows) != 2 || rows[0].NotCompleted != c.want {
			t.Errorf("%#v: the rows are %+v, want %q", c.err, rows, c.want)
			continue
		}
		if strings.Contains(rows[1].NotCompleted, c.want) {
			t.Errorf("%#v: the other address says it too: %q", c.err, rows[1].NotCompleted)
		}
	}
}

// TestAWaitIsRoundedDown is report.Within, which L3 and L4 both stand on: the
// words say "at least this long", so 1999 ms is 1 s and never 2 s.
func TestAWaitIsRoundedDown(t *testing.T) {
	for ms, want := range map[int64]string{
		-1: "before the deadline", 0: "before the deadline", 1: "within 1 ms", 999: "within 999 ms",
		1000: "within 1 s", 1999: "within 1 s", 10_000: "within 10 s",
	} {
		if got := report.Within(ms); got != want {
			t.Errorf("%d ms is said as %q, want %q", ms, got, want)
		}
	}
}
