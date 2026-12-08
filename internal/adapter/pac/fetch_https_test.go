package pac

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The fetch of a script over https - OBS259. Every certificate here is made in
// memory for the one test that uses it, and every server listens on loopback.

// issuer is a certificate authority made for one test.
type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serials atomic.Int64

// newIssuer makes an authority, signed by parent or by itself.
func newIssuer(t *testing.T, name string, parent *issuer) issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serials.Add(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	signer, signerKey := template, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{cert: cert, key: key}
}

// leafShape is what a server certificate says. The zero value is a certificate
// for 127.0.0.1 valid for the next hour, naming no address for its issuer.
type leafShape struct {
	ip      net.IP
	expired bool
	aia     string
}

// leaf makes a server certificate signed by this authority. The server sends it
// ALONE, without the authority - the shape that makes a verifier look for the
// certificate in between.
func (by issuer) leaf(t *testing.T, shape leafShape) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ip, notAfter := net.IPv4(127, 0, 0, 1), time.Now().Add(time.Hour)
	if shape.ip != nil {
		ip = shape.ip
	}
	if shape.expired {
		notAfter = time.Now().Add(-time.Minute)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serials.Add(1)), Subject: pkix.Name{CommonName: "script server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IPAddresses: []net.IP{ip},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if shape.aia != "" {
		template.IssuingCertificateURL = []string{shape.aia}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, by.cert, &key.PublicKey, by.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// servedTLS starts an https server with this certificate, counting the requests
// that reach it, and hands back its address.
func servedTLS(t *testing.T, certificate tls.Certificate, reached *atomic.Int32) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, "DIRECT")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	// A refused handshake is what most of these tests want, and the server's
	// own log of it would be noise.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// rootsOf is a Roots handing over a pool of exactly these certificates.
func rootsOf(certs ...*x509.Certificate) Roots {
	return func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		for _, c := range certs {
			pool.AddCert(c)
		}
		return pool, nil
	}
}

// TestFetchOverHTTPSIsCheckedWithThePoolItIsGiven - the same server, two pools.
// The empty one is the canary: if it fetched too, the pool decided nothing.
func TestFetchOverHTTPSIsCheckedWithThePoolItIsGiven(t *testing.T) {
	root := newIssuer(t, "test root", nil)
	var reached atomic.Int32
	address := servedTLS(t, root.leaf(t, leafShape{}), &reached)
	script := "https://" + address + "/proxy.pac"

	got, err := Fetch(permit, rootsOf(root.cert), 1<<20)(context.Background(), script)
	if err != nil || got != "DIRECT" {
		t.Fatalf("a server the pool trusts was answered with %q, %v", got, err)
	}
	_, err = Fetch(permit, rootsOf(), 1<<20)(context.Background(), script)
	if err == nil || !strings.Contains(err.Error(), "no root this machine trusts") {
		t.Fatalf("a server no root in the pool leads to was answered with %v", err)
	}
	if n := reached.Load(); n != 1 {
		t.Errorf("the server answered %d request(s), and only the fetch with its root may reach it", n)
	}
}

// TestFetchOverHTTPSFetchesNoMissingCertificate is OBS259 itself. The server
// sends its certificate without the one in between, and that certificate names
// an address for its issuer. Probe S40 measured Windows' own verifier fetching
// from that address before the script arrived - a connection outside the allowed
// set, inviolable rule 16. With the pool handed in, nothing may ask it.
func TestFetchOverHTTPSFetchesNoMissingCertificate(t *testing.T) {
	root := newIssuer(t, "test root", nil)
	between := newIssuer(t, "test intermediate", &root)
	var asked, reached atomic.Int32
	issuerAddress := served(t, func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = w.Write(between.cert.Raw)
	})
	address := servedTLS(t, between.leaf(t, leafShape{aia: "http://" + issuerAddress + "/issuer.crt"}), &reached)

	_, err := Fetch(permit, rootsOf(root.cert), 1<<20)(context.Background(), "https://"+address+"/proxy.pac")
	if err == nil || !strings.Contains(err.Error(), "left out a certificate in between") {
		t.Errorf("a server that left out the certificate in between was answered with %v", err)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the address in the server's certificate was asked %d time(s) - a connection nobody authorised", n)
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the script was read %d time(s) from a server whose certificate was refused", n)
	}
}

// TestFetchOverHTTPSSaysWhatWasWrongWithTheCertificate - by type, never by the
// library's text, which repeats the address.
func TestFetchOverHTTPSSaysWhatWasWrongWithTheCertificate(t *testing.T) {
	root := newIssuer(t, "test root", nil)
	for _, c := range []struct {
		label string
		shape leafShape
		want  string
	}{
		{"another name", leafShape{ip: net.IPv4(192, 0, 2, 1)}, "for a name other than the one in the script's address"},
		{"out of date", leafShape{expired: true}, "outside its validity period"},
	} {
		var reached atomic.Int32
		address := servedTLS(t, root.leaf(t, c.shape), &reached)
		_, err := Fetch(permit, rootsOf(root.cert), 1<<20)(context.Background(), "https://"+address+"/proxy.pac")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: answered with %v, want a sentence saying %q", c.label, err, c.want)
			continue
		}
		if strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: the sentence quotes the address back: %q", c.label, err)
		}
	}
}

// TestFetchOverHTTPSWithoutRootsReachesNothing - no pool, no connection: not to
// the server, and not a question to the permission rule either.
func TestFetchOverHTTPSWithoutRootsReachesNothing(t *testing.T) {
	root := newIssuer(t, "test root", nil)
	unreadable := errors.New("the store here could not be read")
	for _, c := range []struct {
		label string
		roots Roots
		is    error
		want  string
	}{
		{"a platform with no reader", nil, ErrHTTPSUnchecked, "gap in certdoctor"},
		{"a store that could not be read", func() (*x509.CertPool, error) { return nil, unreadable }, unreadable, "could not be read"},
		{"no pool and no reason", func() (*x509.CertPool, error) { return nil, nil }, nil, "could not be read"},
	} {
		var reached atomic.Int32
		address := servedTLS(t, root.leaf(t, leafShape{}), &reached)
		var asked []string
		rule := func(a string) error {
			asked = append(asked, a)
			return nil
		}
		_, err := Fetch(rule, c.roots, 1<<20)(context.Background(), "https://"+address+"/proxy.pac")
		if err == nil || !strings.Contains(err.Error(), c.want) || (c.is != nil && !errors.Is(err, c.is)) {
			t.Errorf("%s: answered with %v, want a refusal saying %q", c.label, err, c.want)
		}
		if len(asked) != 0 || reached.Load() != 0 {
			t.Errorf("%s: the rule was asked %v and the server reached %d time(s), and nothing may be", c.label, asked, reached.Load())
		}
	}
}

// TestFetchOverHTTPReadsNoRoots - there is no certificate to check, so the store
// is not read at all, and a platform with no reader still fetches over http.
func TestFetchOverHTTPReadsNoRoots(t *testing.T) {
	address := served(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "DIRECT") })
	var read atomic.Int32
	roots := func() (*x509.CertPool, error) {
		read.Add(1)
		return x509.NewCertPool(), nil
	}
	if _, err := Fetch(permit, roots, 1<<20)(context.Background(), "http://"+address+"/proxy.pac"); err != nil {
		t.Fatalf("a script over http could not be fetched: %v", err)
	}
	if n := read.Load(); n != 0 {
		t.Errorf("the store was read %d time(s) for a fetch with no certificate to check", n)
	}
}
