package handshake

import (
	"context"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// asking is an ordinary handshake over a whole chain in which the server said
// what request says about authenticating us - ADR161. A refusal did not
// complete, the way the adapter reports one.
func asking(request ClientCertificate) Presented {
	shown, _ := shakeReturning(completeChain("aa"))(context.Background(), "", 0, "")
	shown.ClientCertificate = request
	shown.Completed = !request.Refused
	return shown
}

// clientCA is the authority probe S38's servers named in their request.
var clientCA = []string{"CN=S38 client CA"}

// TestWhatTheServerSaidAboutAClientCertificateDecidesTheLayer is ADR161,
// decided by the owner on 2026-12-07: a refusal fails, a request the handshake
// did not enforce warns, and the server that asked for nothing is the canary
// that says neither sentence nor clause is on every row.
func TestWhatTheServerSaidAboutAClientCertificateDecidesTheLayer(t *testing.T) {
	for _, c := range []struct {
		name      string
		request   ClientCertificate
		want      status.Status
		says      []string
		clause    string
		completed bool
	}{
		{"refused", ClientCertificate{Asked: true, Refused: true, Authorities: clientCA, Named: 1}, status.Fail,
			[]string{"the server asked for a client certificate issued by CN=S38 client CA and refused this program",
				"whatever it trusts"},
			", then it asked for a client certificate and refused this program, which sent none", false},
		{"asked and went on", ClientCertificate{Asked: true, Authorities: clientCA, Named: 1}, status.Warn,
			[]string{"the server asked for a client certificate issued by CN=S38 client CA and completed the handshake",
				report.ClientCertificateClose},
			", and it asked for a client certificate", true},
		{"asked for nothing", ClientCertificate{}, status.Pass, []string{"presented the same chain"}, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": asking(c.request)})))
			if got.Status != c.want {
				t.Errorf("the layer answered %s, want %s: %q", got.Status, c.want, got.Detail)
			}
			for _, want := range c.says {
				if !strings.Contains(got.Detail, want) {
					t.Errorf("the layer's line does not say %q: %q", want, got.Detail)
				}
			}
			finding := got.Findings[0]
			if c.clause == "" && strings.Contains(finding.Summary, "client certificate") {
				t.Errorf("a server that asked for nothing has a row speaking of a client certificate: %q", finding.Summary)
			}
			if c.clause != "" && !strings.Contains(finding.Summary, c.clause) {
				t.Errorf("the row does not say %q: %q", c.clause, finding.Summary)
			}
			row := finding.TLSHandshake
			if row.Completed != c.completed || row.ClientCertificateRequested != c.request.Asked {
				t.Errorf("the row says completed %v and requested %v, want %v and %v",
					row.Completed, row.ClientCertificateRequested, c.completed, c.request.Asked)
			}
			// WHAT ARRIVED STAYS ON THE ROW AND GOES TO L5 - ADR161 decision 3, in
			// every case: the chain was read before any refusal.
			if row.Version == "" || len(row.Chain) == 0 || got.Leaf == nil {
				t.Errorf("the row lost what the server presented: version %q, %d certificate(s), leaf for L5 %v",
					row.Version, len(row.Chain), got.Leaf != nil)
			}
			if breach := finding.Breach(); breach != "" {
				t.Errorf("the report's contract refuses the row: %s", breach)
			}
		})
	}
}

// TestTheAuthoritiesAreNamedTwoAndTheRestCounted is ADR161 decision 4: two
// names from the request and the number of the rest, the ones that could not
// be read among them.
func TestTheAuthoritiesAreNamedTwoAndTheRestCounted(t *testing.T) {
	for _, c := range []struct {
		names []string
		named int
		want  string
	}{
		{nil, 0, " without naming an authority"},
		{nil, 3, " issued by one of 3 authority(ies) it names"},
		{[]string{"CN=A"}, 1, " issued by CN=A"},
		{[]string{"CN=A"}, 4, " issued by CN=A or by one of 3 more authority(ies) it names"},
		{[]string{"CN=A", "CN=B"}, 2, " issued by CN=A or by CN=B"},
		{[]string{"CN=A", "CN=B"}, 5, " issued by CN=A, by CN=B or by one of 3 more authority(ies) it names"},
		// A longer list than the sentence names is cut here too.
		{[]string{"CN=A", "CN=B", "CN=C"}, 3, " issued by CN=A, by CN=B or by one of 1 more authority(ies) it names"},
		// A count below the names handed in claims nothing more.
		{[]string{"CN=A"}, 0, " issued by CN=A"},
	} {
		if got := authorities(ClientCertificate{Asked: true, Authorities: c.names, Named: c.named}); got != c.want {
			t.Errorf("%v of %d: got %q, want %q", c.names, c.named, got, c.want)
		}
	}
}

// TestOneAddressRefusingIsCountedAndFails: a client sent to that address is
// refused, whatever the address beside it does - the way a name is counted.
func TestOneAddressRefusingIsCountedAndFails(t *testing.T) {
	in := workingInput(shakeNeeding(map[string]Presented{
		"192.0.2.11": asking(ClientCertificate{Asked: true, Refused: true, Authorities: clientCA, Named: 1}),
	}))
	in.Addresses = func() []string { return []string{"192.0.2.10", "192.0.2.11"} }

	got := Ask(context.Background(), in)
	if got.Status != status.Fail || !strings.HasPrefix(got.Detail, "1 of 2 address(es) asked for a client certificate") {
		t.Errorf("one address of two refusing answered %s: %q", got.Status, got.Detail)
	}
	rows := rowsOf(got)
	if !rows[0].Completed || rows[1].Completed || rows[1].NotCompleted != refusedReason {
		t.Errorf("the rows do not say which address refused: %+v", rows)
	}
}

// TestTheServersOwnFaultsAreSaidBeforeTheRequest is the order of ADR161: a
// name the certificate does not cover fails every client, so it is said before
// a refusal - and a missing issuer, the warning a trust rung quotes, is said
// before a request that went on. The other two orders are the canary: a
// refusal outranks the missing issuer, and the request outranks nothing it
// should not.
func TestTheServersOwnFaultsAreSaidBeforeTheRequest(t *testing.T) {
	refusal := ClientCertificate{Asked: true, Refused: true, Authorities: clientCA, Named: 1}
	request := ClientCertificate{Asked: true, Authorities: clientCA, Named: 1}
	for _, c := range []struct {
		name  string
		shown func() Presented
		want  status.Status
		opens string
	}{
		{"a refusal beside a name not covered", func() Presented {
			p := asking(refusal)
			p.Name = NameNotCovered
			return p
		}, status.Fail, "the server presented a certificate"},
		{"a refusal beside a missing issuer", func() Presented {
			p := asking(refusal)
			p.Chain = leafOnly("aa")
			return p
		}, status.Fail, "the server asked for a client certificate"},
		{"a request beside a missing issuer", func() Presented {
			p := asking(request)
			p.Chain = leafOnly("aa")
			return p
		}, status.Warn, "the server presented 1 certificate(s) and did not send the issuer"},
		{"a request beside a suite only Go leaves out", func() Presented {
			p := asking(request)
			p.Older, p.CipherSuiteName = OlderSuite, "TLS_RSA_WITH_AES_256_GCM_SHA384"
			return p
		}, status.Warn, "the server asked for a client certificate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": c.shown()})))
			if got.Status != c.want || !strings.HasPrefix(got.Detail, c.opens) {
				t.Errorf("answered %s with %q, want %s opening with %q", got.Status, got.Detail, c.want, c.opens)
			}
		})
	}
}

// TestARefusalOnTheOlderOfferSaysTheServerAnswered: the server quoted for a
// version the RFCs forbid did not complete the handshake when it refused us
// afterwards, so the line does not say it did.
func TestARefusalOnTheOlderOfferSaysTheServerAnswered(t *testing.T) {
	shown := asking(ClientCertificate{Asked: true, Refused: true, Named: 0})
	shown.Older, shown.Version = OlderVersion, "TLS 1.0"
	got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": shown})))
	if got.Status != status.Fail || !strings.HasPrefix(got.Detail, "the server answered only at TLS 1.0") {
		t.Errorf("answered %s with %q", got.Status, got.Detail)
	}
}

// TestARefusalCarryingNoCertificateIsOurDefect: the adapter reports a refusal
// only after the server's certificates were read, so one without any is ours -
// and the row says so instead of describing a server's side that held nothing.
func TestARefusalCarryingNoCertificateIsOurDefect(t *testing.T) {
	shown := asking(ClientCertificate{Asked: true, Refused: true})
	shown.Chain = nil
	got := Ask(context.Background(), workingInput(shakeNeeding(map[string]Presented{"192.0.2.10": shown})))
	rows := rowsOf(got)
	if got.Status != status.Fail || len(rows) != 1 || rows[0].Version != "" ||
		!strings.Contains(rows[0].NotCompleted, "a defect on our side") {
		t.Errorf("a refusal with no certificate answered %s, rows %+v", got.Status, rows)
	}
}
