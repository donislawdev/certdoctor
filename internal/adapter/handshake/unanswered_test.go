package handshake

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
)

// answering reads a hello and answers it with the given bytes, then closes the
// way a server does - after the client had time to read them.
func answering(said string) func(net.Conn) {
	return func(conn net.Conn) {
		if !readHello(conn) {
			return
		}
		_, _ = io.WriteString(conn, said)
		_, _ = io.Copy(io.Discard, conn)
	}
}

func shakeOnce(ctx context.Context, host string, port int) error {
	_, err := Shake(func(string) error { return nil })(ctx, host, port, "partner.test")
	return err
}

// TestAnAnswerThatIsNotTLSIsNamed drives a real handshake against a port that
// speaks something else. Until 2026-12-22 each of these read "the server refused
// every TLS version and cipher suite this program can offer", about a server
// that refused nothing.
func TestAnAnswerThatIsNotTLSIsNamed(t *testing.T) {
	for _, c := range []struct {
		name, said string
		plainHTTP  bool
	}{
		{"an HTTP server's 400", "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", true},
		{"a page with no status line", "<!DOCTYPE HTML>\n<html></html>\n", true},
		{"a page with no status line and no doctype", "<HTML><head></head></HTML>\n", true},
		{"an SSH banner", "SSH-2.0-OpenSSH_10.2\r\n", false},
		{"a mail server's greeting", "220 mail.example ESMTP ready\r\n", false},
	} {
		host, port, accepted := listen(t, answering(c.said))
		err := shakeOnce(context.Background(), host, port)
		var other core.NotTLS
		if !errors.As(err, &other) {
			t.Errorf("%s came back as %v", c.name, err)
			continue
		}
		if other.PlainHTTP != c.plainHTTP {
			t.Errorf("%s: looks like plain HTTP %t, want %t", c.name, other.PlainHTTP, c.plainHTTP)
		}
		// NO SECOND OFFER: what the server speaks does not depend on which TLS
		// versions it was offered.
		if got := accepted.Load(); got != 1 {
			t.Errorf("%s: %d connection(s) were made, and one was enough", c.name, got)
		}
	}
}

// TestARecordThatIsBrokenTLSIsStillTheServers is the canary: a server that
// refuses with an alert, and a record crypto/tls hands back without the
// connection, are TLS spoken badly and not another protocol.
func TestARecordThatIsBrokenTLSIsStillTheServers(t *testing.T) {
	host, port, _ := listen(t, answering("\x15\x03\x03\x00\x02\x02\x28"))
	if err := shakeOnce(context.Background(), host, port); !errors.Is(err, core.ErrRefusedEveryOffer) {
		t.Errorf("an alert came back as %v", err)
	}
	broken := tls.RecordHeaderError{Msg: "oversized record received", RecordHeader: [5]byte{'H', 'T', 'T', 'P', '/'}}
	if other, is := notTLS(broken); is {
		t.Errorf("a record the library kept no connection for was read as %+v", other)
	}
}

// TestAServerThatSaysNothingIsToldFromOneThatStopped: both are the deadline,
// and only the first of them answered nothing.
func TestAServerThatSaysNothingIsToldFromOneThatStopped(t *testing.T) {
	const patience = 300 * time.Millisecond

	host, port, _ := listen(t, answering(""))
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	var silent core.Silent
	if err := shakeOnce(ctx, host, port); !errors.As(err, &silent) {
		t.Errorf("a server that sent nothing back came back as %v", err)
	}
	if silent.Waited <= 0 || silent.Waited > 100*patience {
		t.Errorf("the wait recorded is %v, and the deadline was %v", silent.Waited, patience)
	}

	// The canary: the start of a record, and then silence. "Nothing answered"
	// would be untrue about this one.
	host, port, _ = listen(t, answering("\x16\x03\x03\x00\x7a"))
	stopped, cancelStopped := context.WithTimeout(context.Background(), patience)
	defer cancelStopped()
	if err := shakeOnce(stopped, host, port); !errors.Is(err, core.ErrTimeout) || errors.As(err, &silent) {
		t.Errorf("a server that stopped in the middle came back as %v", err)
	}
}

// TestTheOlderOfferCanFindOutItIsNotTLS: a server that writes its answer and
// resets the connection can lose the answer on the way, so the first attempt
// reads as dropped and the second one says what is there.
func TestTheOlderOfferCanFindOutItIsNotTLS(t *testing.T) {
	first := try{err: core.Dropped{Words: "the connection was reset"}}
	other := core.NotTLS{PlainHTTP: true}
	if _, got := afterOlderOffer(first, try{err: other}); !errors.Is(got, other) {
		t.Errorf("the second attempt read plain HTTP and the answer was %v", got)
	}
	for _, settled := range []error{other, core.Silent{Waited: time.Second}} {
		if (try{err: settled}).worthAnOlderOffer() {
			t.Errorf("after %v the older offer was asked, which that answer is not about", settled)
		}
	}
}
