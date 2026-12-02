package handshake

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
)

// THIS FILE STANDS UP SERVERS THAT SPEAK ONLY WHAT THE OLDER OFFER EXISTS FOR,
// and is on the guard's list for it (internal/guard/older_test.go): a server
// that speaks only TLS 1.0 or only RC4 is the state this program diagnoses, and
// no other test needs to name either.

// shakeAt hands shakes with one server config and counts the connections the
// adapter made.
func shakeAt(t *testing.T, config *tls.Config) (core.Presented, int32, error) {
	t.Helper()
	host, port, accepted := listen(t, func(conn net.Conn) { _ = tls.Server(conn, config).Handshake() })
	shown, err := Shake(func(string) error { return nil })(context.Background(), host, port, "partner.test")
	return shown, accepted.Load(), err
}

// TestAServerOnAnOlderVersionIsReachedOnTheOlderOffer is B3 at the wire -
// ADR159. Measured with probe S37: tls-v1-0 and tls-v1-1.badssl.com refused the
// first offer, and completed on the older one with the chain to show.
func TestAServerOnAnOlderVersionIsReachedOnTheOlderOffer(t *testing.T) {
	_, intermediate, leaf := bundle(t)
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		config := serverConfig(leaf, intermediate, true)
		config.MinVersion, config.MaxVersion = version, version
		shown, asked, err := shakeAt(t, config)
		if err != nil {
			t.Fatalf("a server speaking only %s came back as %v", tls.VersionName(version), err)
		}
		if shown.Older != core.OlderVersion || shown.Version != tls.VersionName(version) {
			t.Errorf("a server speaking only %s was reported at %q, needing %d", tls.VersionName(version), shown.Version, shown.Older)
		}
		if len(shown.Chain) != 2 {
			t.Errorf("the older offer showed %d certificate(s) of 2", len(shown.Chain))
		}
		if asked != 2 {
			t.Errorf("%d connection(s) for one refused offer and one older one", asked)
		}
	}
}

// TestAnOlderSuiteIsNamedAndRC4IsToldApart is B4 at the wire - ADR159. RFC 7465
// forbids RC4 alone of the older suites, so the adapter says which one it was.
func TestAnOlderSuiteIsNamedAndRC4IsToldApart(t *testing.T) {
	_, intermediate, leaf := bundle(t)
	for suite, want := range map[uint16]core.Older{
		tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:        core.OlderRC4,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: core.OlderSuite,
	} {
		config := serverConfig(leaf, intermediate, true)
		config.MaxVersion = tls.VersionTLS12
		config.CipherSuites = []uint16{suite}
		shown, _, err := shakeAt(t, config)
		if err != nil {
			t.Fatalf("a server offering only %s came back as %v", tls.CipherSuiteName(suite), err)
		}
		if shown.Older != want || shown.CipherSuite != suite {
			t.Errorf("a server offering only %s was reported with %s, needing %d, want %d",
				tls.CipherSuiteName(suite), shown.CipherSuiteName, shown.Older, want)
		}
	}
}

// TestAnOrdinaryServerIsAskedOnce is the canary for the two above: the older
// offer is a second connection, and a server that took the first offer must
// never get one, nor be described as needing anything.
func TestAnOrdinaryServerIsAskedOnce(t *testing.T) {
	_, intermediate, leaf := bundle(t)
	shown, asked, err := shakeAt(t, serverConfig(leaf, intermediate, true))
	if err != nil || shown.Older != core.OlderNone {
		t.Fatalf("an ordinary server came back as %v, needing %d", err, shown.Older)
	}
	if asked != 1 {
		t.Errorf("an ordinary server was connected to %d times", asked)
	}
}

// refuseEveryHello is a server that reads the client's hello and answers with
// a handshake_failure alert, whatever was offered - the shape probe S37 met on
// dh480 to dh2048.badssl.com, which offer only suites crypto/tls does not have.
func refuseEveryHello(conn net.Conn) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, conn, int64(header[3])<<8|int64(header[4])); err != nil {
		return
	}
	// A fatal alert (2) of handshake_failure (40), RFC 8446 section 6.
	_, _ = conn.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 40})
}

// TestAServerRefusingEveryOfferIsNotBlamed - ADR159, decided by the owner: both
// offers refused before a certificate arrived is a server this program's
// library cannot reach, and OpenSSL completed two such servers in probe S37.
func TestAServerRefusingEveryOfferIsNotBlamed(t *testing.T) {
	host, port, accepted := listen(t, refuseEveryHello)
	_, err := Shake(func(string) error { return nil })(context.Background(), host, port, "partner.test")
	if !errors.Is(err, core.ErrRefusedEveryOffer) {
		t.Errorf("a server refusing every hello came back as %v", err)
	}
	if got := accepted.Load(); got != 2 {
		t.Errorf("%d connection(s), and both offers are one each", got)
	}
}

// TestTheAnswerFollowsWhatEachOfferGot pins when the older offer is made and
// whose account stands after it, for the outcomes a loopback server cannot
// produce on demand.
func TestTheAnswerFollowsWhatEachOfferGot(t *testing.T) {
	ended := core.EndedHere{Words: "tls: server selected unsupported protocol version 301"}
	unopened := core.NotOpened{Words: "nothing answered"}
	for _, c := range []struct {
		first try
		worth bool
	}{
		{try{err: core.ErrRejected}, true},
		{try{err: ended}, true},
		{try{err: core.ErrRejected, read: true}, false},
		{try{err: core.ErrTimeout}, false},
		{try{err: unopened}, false},
		{try{}, false},
	} {
		if got := c.first.worthAnOlderOffer(); got != c.worth {
			t.Errorf("after %v the older offer is worth asking: %t, want %t", c.first.err, got, c.worth)
		}
	}

	first := try{err: ended}
	for _, c := range []struct {
		second try
		want   error
	}{
		{try{err: core.ErrRejected}, core.ErrRefusedEveryOffer},
		{try{err: core.ErrRejected, read: true}, core.ErrRejected},
		{try{err: core.EndedHere{Words: "x509: negative serial number"}}, core.EndedHere{Words: "x509: negative serial number"}},
		{try{err: core.ErrTimeout}, ended},
		{try{err: unopened}, ended},
	} {
		if _, got := afterOlderOffer(first, c.second); !errors.Is(got, c.want) {
			t.Errorf("after the older offer got %v, the answer was %v, want %v", c.second.err, got, c.want)
		}
	}
	if shown, err := afterOlderOffer(first, try{shown: core.Presented{Completed: true}}); err != nil || !shown.Completed {
		t.Errorf("a completed older offer came back as %v", err)
	}
}

// TestTheOlderOfferIsEverySuiteTheLibraryHas: the list is the library's own,
// so a suite a later Go adds or drops follows without a change here.
func TestTheOlderOfferIsEverySuiteTheLibraryHas(t *testing.T) {
	offered := everySuite()
	for _, suite := range tls.InsecureCipherSuites() {
		if !slices.Contains(offered, suite.ID) {
			t.Errorf("the older offer leaves out %s", suite.Name)
		}
	}
	for _, suite := range tls.CipherSuites() {
		only13 := !slices.Contains(suite.SupportedVersions, tls.VersionTLS12)
		if slices.Contains(offered, suite.ID) == only13 {
			t.Errorf("%s is offered %t, and it is a TLS 1.3 suite %t", suite.Name, !only13, only13)
		}
	}
}
