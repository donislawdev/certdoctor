package handshake

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// serveHolding answers each connection with a handshake and then keeps it open
// until the client closes it, writing first when say is not empty.
//
// HOLDING IS THE POINT: a server closing right after the handshake is what a
// refusal looks like in TLS 1.3 - ADR161 - so a server that only asked has to
// stay, the way an HTTPS server waits for a request.
func serveHolding(t *testing.T, config *tls.Config, say ...byte) (string, int) {
	t.Helper()
	host, port, _ := listen(t, func(conn net.Conn) {
		server := tls.Server(conn, config)
		if server.Handshake() != nil {
			return
		}
		if len(say) > 0 {
			_, _ = server.Write(say)
		}
		_, _ = io.Copy(io.Discard, server)
	})
	return host, port
}

// authoritiesFor is a pool of n authorities for a server to name in its request,
// and their subjects as the report renders them, in the pool's order.
func authoritiesFor(t *testing.T, n int) (*x509.CertPool, []string) {
	t.Helper()
	pool := x509.NewCertPool()
	var names []string
	for i := range n {
		ca := mint(t, "certdoctor client authority "+string(rune('A'+i)), nil, true)
		pool.AddCert(ca.cert)
		names = append(names, certfacts.Name(ca.cert.Subject))
	}
	return pool, names
}

// TestWhatTheServerSaysAboutAClientCertificateIsReported is ADR161 at the wire,
// the four cases probe S38 measured on Go servers, in TLS 1.2 and 1.3.
//
// A server requiring a certificate refuses in both versions, with what it
// presented kept. A server asking optionally does not, and neither does one
// that asked for nothing and closed at once - the canary that the read after a
// TLS 1.3 handshake happens only after a request.
func TestWhatTheServerSaysAboutAClientCertificateIsReported(t *testing.T) {
	_, intermediate, leaf := bundle(t)
	pool, names := authoritiesFor(t, 3)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, c := range []struct {
			name    string
			auth    tls.ClientAuthType
			hold    bool
			asked   bool
			refused bool
		}{
			{"required", tls.RequireAnyClientCert, false, true, true},
			{"optional", tls.RequestClientCert, true, true, false},
			{"nothing asked, closed at once", tls.NoClientCert, false, false, false},
		} {
			t.Run(tls.VersionName(version)+" "+c.name, func(t *testing.T) {
				config := serverConfig(leaf, intermediate, true)
				config.MinVersion, config.MaxVersion = version, version
				config.ClientAuth, config.ClientCAs = c.auth, pool
				serving := serve
				if c.hold {
					serving = func(t *testing.T, config *tls.Config) (string, int) { return serveHolding(t, config) }
				}
				host, port := serving(t, config)

				shown, err := Shake(func(string) error { return nil })(context.Background(), host, port, "partner.test")
				if err != nil {
					t.Fatalf("the shake answered with an error, and a refusal is a record: %v", err)
				}
				request := shown.ClientCertificate
				if request.Asked != c.asked || request.Refused != c.refused || shown.Completed == c.refused {
					t.Fatalf("the record says %+v, completed %v - want asked %v, refused %v",
						request, shown.Completed, c.asked, c.refused)
				}
				// WHAT ARRIVED IS KEPT BESIDE A REFUSAL - ADR161 decision 3.
				if len(shown.Chain) != 2 || shown.Version != tls.VersionName(version) || shown.Name != core.NameCovered {
					t.Errorf("the record lost what the server presented: %d certificate(s), %q, name %v",
						len(shown.Chain), shown.Version, shown.Name)
				}
				if !c.asked {
					return
				}
				// THE REQUEST NAMED THREE, AND TWO ARE SHOWN - ADR161 decision 4.
				if request.Named != 3 || len(request.Authorities) != 2 ||
					request.Authorities[0] != names[0] || request.Authorities[1] != names[1] {
					t.Errorf("the request's authorities came back as %q of %d, want %q of 3",
						request.Authorities, request.Named, names[:2])
				}
			})
		}
	}
}

// TestDataAfterTheHandshakeIsNotARefusal: a server speaking HTTP/2 sends its
// settings before any request - example.com in probe S38 - and that is the
// server going on, not turning us away.
func TestDataAfterTheHandshakeIsNotARefusal(t *testing.T) {
	_, intermediate, leaf := bundle(t)
	config := serverConfig(leaf, intermediate, true)
	config.MinVersion, config.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	config.ClientAuth = tls.RequestClientCert
	host, port := serveHolding(t, config, 's', 'e', 't')

	shown, err := Shake(func(string) error { return nil })(context.Background(), host, port, "partner.test")
	if err != nil || !shown.Completed || shown.ClientCertificate.Refused {
		t.Errorf("a server that asked and then spoke was read as %+v, completed %v, error %v",
			shown.ClientCertificate, shown.Completed, err)
	}
}

// TestTheReadAfterTheHandshakeEndsAtTheAttemptsDeadline: the window is twice
// the handshake, and never past what the attempt was given. Silence is not a
// refusal, and the end of the connection is - the canary that the function
// does answer yes.
func TestTheReadAfterTheHandshakeEndsAtTheAttemptsDeadline(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if refusedAfter(ctx, ours, 10*time.Second) {
		t.Error("silence was read as a refusal")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("the read waited %v against an attempt given 50 ms", took)
	}

	go func() { _ = theirs.Close() }()
	if !refusedAfter(context.Background(), ours, time.Millisecond) {
		t.Error("a connection the server closed was not read as a refusal")
	}
}

// TestTheEndOfAConnectionIsToldFromSilence is the shape of each error the read
// after a handshake can meet, by type and never by text.
func TestTheEndOfAConnectionIsToldFromSilence(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: certificate required")}
	deadline := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"nothing", nil, false},
		{"an alert", alert, true},
		{"the connection closed", io.EOF, true},
		{"the connection cut short", io.ErrUnexpectedEOF, true},
		{"the read's own deadline", deadline, false},
		{"the attempt's deadline", context.DeadlineExceeded, false},
		{"the run cancelled", context.Canceled, false},
		{"our own library's words", errors.New("tls: received unexpected handshake message"), false},
	} {
		if got := closedOnUs(c.err); got != c.want {
			t.Errorf("%s: closedOnUs answered %v, want %v", c.name, got, c.want)
		}
	}
}

// TestARequestsAuthoritiesAreReadTwoAndCounted: a name that is not a
// distinguished name is counted and not shown, a long one is cut, and parsing
// stops at the two a sentence names.
func TestARequestsAuthoritiesAreReadTwoAndCounted(t *testing.T) {
	encode := func(name pkix.Name) []byte {
		der, err := asn1.Marshal(name.ToRDNSequence())
		if err != nil {
			t.Fatalf("encoding %v: %v", name, err)
		}
		return der
	}
	long := pkix.Name{CommonName: strings.Repeat("a", 3*authorityLimit)}
	request := askedBy([][]byte{
		{0x30, 0x03, 0x01},
		encode(pkix.Name{CommonName: "first", Organization: []string{"certdoctor test"}}),
		encode(long),
		encode(pkix.Name{CommonName: "never parsed"}),
	})
	if !request.Asked || request.Named != 4 || len(request.Authorities) != 2 {
		t.Fatalf("four names came back as %+v", request)
	}
	if request.Authorities[0] != "CN=first,O=certdoctor test" {
		t.Errorf("the first readable name is %q", request.Authorities[0])
	}
	if cut := request.Authorities[1]; len(cut) > authorityLimit+len("...") || !strings.HasSuffix(cut, "...") {
		t.Errorf("a long name came back %d bytes long", len(cut))
	}

	if empty := askedBy(nil); !empty.Asked || empty.Named != 0 || empty.Authorities != nil {
		t.Errorf("a request naming nothing came back as %+v", empty)
	}
}
