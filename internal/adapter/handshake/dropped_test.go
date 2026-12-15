package handshake

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
)

// OBS263: a connection reset or closed in the middle of a handshake is the
// wire, not a server refusing, and the layer may not say otherwise.

// readHello reads one TLS record from the client, so what the server does next
// happens in the middle of a handshake.
func readHello(conn net.Conn) bool {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return false
	}
	_, err := io.CopyN(io.Discard, conn, int64(header[3])<<8|int64(header[4]))
	return err == nil
}

// resetOnHello answers a hello by resetting the connection: closing with no
// linger sends a reset rather than an orderly close.
func resetOnHello(conn net.Conn) {
	if readHello(conn) {
		_ = conn.(*net.TCPConn).SetLinger(0)
	}
}

// closeOnHello answers a hello by closing the connection, with no alert.
func closeOnHello(conn net.Conn) { readHello(conn) }

// TestADroppedHandshakeIsNotARefusal runs both against a real handshake. Before
// OBS263 both came back as the server refusing every TLS version and cipher
// suite this program can offer.
func TestADroppedHandshakeIsNotARefusal(t *testing.T) {
	for _, c := range []struct {
		name   string
		handle func(net.Conn)
		words  string
	}{
		{"a reset", resetOnHello, "the connection was reset"},
		{"a close without an alert", closeOnHello, closedWithoutAlert},
	} {
		host, port, accepted := listen(t, c.handle)
		_, err := Shake(func(string) error { return nil })(context.Background(), host, port, "partner.test")
		var dropped core.Dropped
		if !errors.As(err, &dropped) {
			t.Errorf("%s in the middle of a handshake came back as %v", c.name, err)
			continue
		}
		if dropped.Words != c.words {
			t.Errorf("%s was named %q, want %q", c.name, dropped.Words, c.words)
		}
		// THE OLDER OFFER IS STILL MADE: a server closing on a hello it does
		// not like looks exactly like this.
		if got := accepted.Load(); got != 2 {
			t.Errorf("%s: %d connection(s), and both offers are one each", c.name, got)
		}
	}
}

// TestADropIsNeverHeldAgainstTheServer pins whose account stands when one of
// the two offers was dropped and the other refused.
func TestADropIsNeverHeldAgainstTheServer(t *testing.T) {
	dropped := core.Dropped{Words: "the connection was reset"}
	if !(try{err: dropped}).worthAnOlderOffer() {
		t.Error("a first offer dropped before the certificates arrived does not ask the older offer")
	}
	if (try{err: dropped, read: true}).worthAnOlderOffer() {
		t.Error("a drop after the certificates were read asked the older offer, which is not about what was offered")
	}
	for _, c := range []struct {
		first, second try
		want          error
	}{
		// The first offer was never refused, so "every offer" was not.
		{try{err: dropped}, try{err: core.ErrRejected}, dropped},
		// The older offer did not say the server cannot speak it - the answer
		// before OBS263 was unknown, and a drop may not turn it into a failure.
		{try{err: core.ErrRejected}, try{err: dropped}, dropped},
		{try{err: dropped}, try{err: dropped}, dropped},
		// The canary: both refused by an alert is still every offer refused.
		{try{err: core.ErrRejected}, try{err: core.ErrRejected}, core.ErrRefusedEveryOffer},
	} {
		if _, got := afterOlderOffer(c.first, c.second); !errors.Is(got, c.want) {
			t.Errorf("first %v, older %v: the answer was %v, want %v", c.first.err, c.second.err, got, c.want)
		}
	}
}
