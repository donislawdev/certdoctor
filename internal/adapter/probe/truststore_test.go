package probe

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// authority IS check_ca - an authority by its basic constraints, and never one
// whose key usage leaves out signing certificates.
func TestOnlyAnAuthorityIsHandedToWindows(t *testing.T) {
	from, to := window()
	root, rootKey := mint(t, "a root", 1, nil, nil, true, from, to)
	inter, interKey := mint(t, "an intermediate", 2, root, rootKey, true, from, to)
	leaf, _ := mint(t, "server.test", 3, inter, interKey, false, from, to)
	strayCA, _ := mint(t, "a CA that may not sign certificates", 10, nil, nil, true, from, to, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})
	// basic constraints alone say "not an authority" when no key usage says anything.
	bare, _ := mint(t, "bare.test", 11, nil, nil, false, from, to, func(c *x509.Certificate) { c.KeyUsage = 0 })
	for _, c := range []struct {
		name string
		der  []byte
		want bool
	}{
		{"a root", root, true},
		{"an intermediate", inter, true},
		{"a server's certificate", leaf, false},
		{"a CA whose key usage leaves out signing", strayCA, false},
		{"a server's certificate with no key usage", bare, false},
	} {
		if got := authority(parsed(t, c.der)[0]); got != c.want {
			t.Errorf("%s: authority says %v", c.name, got)
		}
	}

	// ONE THE GO LIBRARY CANNOT READ IS KEPT, for the verifier to count - ADR128.
	junk := []byte{1, 2, 3}
	if kept := AuthoritiesOnly(bundleOf(t, root, junk, leaf, inter)); string(kept) != string(bundleOf(t, root, junk, inter)) {
		t.Errorf("the bundle kept %q", kept)
	}

	// WITHOUT BASIC CONSTRAINTS check_ca takes a self-issued version 1
	// certificate, and one whose key usage allows signing - built as structs,
	// since crypto/x509 writes version 3 alone and authority reads only fields.
	usage := []pkix.Extension{{Id: keyUsageID}}
	for _, c := range []struct {
		name string
		cert *x509.Certificate
		want bool
	}{
		{"a self-issued version 1", &x509.Certificate{Version: 1, RawSubject: []byte("a"), RawIssuer: []byte("a")}, true},
		{"a version 1 issued by another", &x509.Certificate{Version: 1, RawSubject: []byte("a"), RawIssuer: []byte("b")}, false},
		{"a key usage allowing signing", &x509.Certificate{Version: 3, Extensions: usage,
			KeyUsage: x509.KeyUsageCertSign}, true},
		{"neither", &x509.Certificate{Version: 3}, false},
	} {
		if got := authority(c.cert); got != c.want {
			t.Errorf("%s: authority says %v", c.name, got)
		}
	}
}

// ONLY A SELF-SIGNED CERTIFICATE ENDS A CHAIN there, and one the Go library
// cannot read may be such a one.
func TestOnlyASelfSignedCertificateEndsAChain(t *testing.T) {
	from, to := window()
	root, rootKey := mint(t, "a root", 1, nil, nil, true, from, to)
	inter, _ := mint(t, "an intermediate", 2, root, rootKey, true, from, to)
	for name, c := range map[string]struct {
		ders [][]byte
		want bool
	}{
		"nothing":                         {nil, false},
		"an intermediate alone":           {[][]byte{inter}, false},
		"a root after an intermediate":    {[][]byte{inter, root}, true},
		"one Go cannot read after a good": {[][]byte{inter, {1, 2, 3}}, true},
	} {
		if got := EndsAChain(bundleOf(t, c.ders...)); got != c.want {
			t.Errorf("%s: EndsAChain says %v", name, got)
		}
	}
}

// A LIST WITH NO CERTIFICATE IN IT REFUSES, and says which list it was. One that
// holds a block is judged, and with no chain there is nothing to refuse.
func TestAListWithNoCertificateIsARefusal(t *testing.T) {
	anchor, leaf := anchorAndLeaf(t)
	store := report.TrustStore{Runtime: "npm"}
	if !RefusesForEmptyList(&store, []byte("# nothing yet\n"), [][]byte{leaf}, "the file /corp.pem") {
		t.Fatal("a list with no certificate did not refuse")
	}
	if store.TrustsPresentedChain == nil || *store.TrustsPresentedChain || store.TrustFailure != report.UnknownAuthority ||
		store.RefusalDetail != "the file /corp.pem holds no certificate, so npm trusts none" {
		t.Errorf("the refusal is %+v", store)
	}
	for name, c := range map[string]struct {
		list  []byte
		chain [][]byte
	}{"a list with a certificate": {anchor, [][]byte{leaf}}, "no chain": {nil, nil}} {
		store := report.TrustStore{Runtime: "npm"}
		if RefusesForEmptyList(&store, c.list, c.chain, "it") || store.TrustsPresentedChain != nil {
			t.Errorf("%s was refused: %+v", name, store)
		}
	}
}

// THE HOME DIRECTORY IS THE VARIABLE THE PLATFORM KEEPS IT IN, and only when it
// names one place.
func TestTheHomeOfAnAccountIsTheVariableOfItsPlatform(t *testing.T) {
	for _, c := range []struct{ platform, variable, want string }{
		{"linux", "HOME=/home/jdoe", "/home/jdoe"},
		{"windows", `USERPROFILE=C:\Users\jdoe`, `C:\Users\jdoe`},
		{"windows", "HOME=/home/jdoe", ""},
		{"linux", "HOME=jdoe", ""},
		{"linux", "PATH=/bin", ""},
	} {
		if got := AccountHome(VariablesLookup([]string{c.variable}, c.platform), c.platform); got != c.want {
			t.Errorf("on %s with %s the home is %q", c.platform, c.variable, got)
		}
	}
}

// A FILE IS SPELLED AS THE PLATFORM STORE'S ROW SPELLS IT when it is that row's
// file after links, on Linux, where that row has a file.
func TestAFileIsSpelledAsThePlatformStoreSpellsIt(t *testing.T) {
	m := newMachine("debian").withBundle("/etc/ssl/certs/ca-certificates.crt")
	bundle := "/etc/ssl/certs/ca-certificates.crt"
	resolve := func(path string) (string, error) {
		if path == "/opt/tool/cacert.pem" {
			return bundle, nil
		}
		return path, nil
	}
	for _, c := range []struct{ platform, path, want string }{
		{"linux", "/opt/tool/cacert.pem", bundle},
		{"linux", "/opt/other/cacert.pem", "/opt/other/cacert.pem"},
		{"darwin", "/opt/tool/cacert.pem", "/opt/tool/cacert.pem"},
	} {
		if got := AsPlatformSpells(m.source, resolve, c.platform, c.path); got != c.want {
			t.Errorf("on %s %s is spelled %s", c.platform, c.path, got)
		}
	}
}
