package openssl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// expiredUnder is a self-signed certificate whose time has passed.
func expiredUnder(t testing.TB) [][]byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "expired.test"},
		NotBefore: atNoon().Add(-48 * time.Hour), NotAfter: atNoon().Add(-24 * time.Hour), BasicConstraintsValid: true,
		IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	return [][]byte{der}
}

// drawn is a machine drawn from bytes: what stands in the file and the directory,
// which variables are set, and whether the openssl reads the places it prints.
func drawn(b bench, seed []byte) world {
	draw := func(n int) int {
		if len(seed) == 0 {
			return 0
		}
		next := int(seed[0]) % n
		seed = seed[1:]
		return next
	}
	contents := func() string {
		var out strings.Builder
		for range draw(4) {
			out.WriteString([]string{list509(b.other), list509(b.root), list509(b.inter), damaged(),
				block("X509 CERTIFICATE", b.root), trustedFor(b.root), "a line somebody wrote\n",
				block("PRIVATE KEY", []byte("not read"))}[draw(8)])
		}
		return out.String()
	}
	w := debian(b).with(map[string]string{
		debianBundle: contents(), "/etc/ssl/certs/0a1b2c3d.0": contents(), "/etc/ssl/certs/deadbeef.0": contents(),
		"/named/ca.pem": contents(), "/named/hashed/deadbeef.0": contents()})
	w.env.CertFile = []*string{nil, nil, text(""), text("/named/ca.pem"), text("/named/missing.pem"), text("ca.pem")}[draw(6)]
	w.env.CertDir = []*string{nil, nil, text(""), text("/named/hashed"), text(":/named/hashed:/etc/ssl/certs"), text("rel")}[draw(6)]
	w.program.file = []string{"/etc/ssl/cert.pem", "/etc/ssl/cert.pem", ""}[draw(3)]
	w.program.directory = []string{"/etc/ssl/certs", "/etc/ssl/certs", ""}[draw(3)]
	return w
}

// contradicts says a row states something the openssl of this machine would not do.
// UNKNOWN never does: it is what the row is for when this program cannot tell.
func contradicts(w world, b bench, got string) bool {
	fromFile, fromDirectory := w.reads()
	closes := slices.Contains(append(fromFile, fromDirectory...), string(b.root))
	return got == trusts && !closes || got == refuses && closes
}

// THE PROPERTY THE WHOLE ROW STANDS ON: whatever is on the disk, whatever the
// variables name and whether this openssl reads the places it prints, the row never says it
// trusts a chain it refuses, nor the other way round.
func FuzzTheRowNeverContradictsTheProgram(f *testing.F) {
	b := newBench(f)
	for _, seed := range []string{"", "\x01\x01", "\x02\x01\x03\x01\x01", "\x01\x00\x01\x00\x01\x01\x00\x00\x03\x03\x00\x00",
		"\x02\x01\x00\x01\x05\x00\x00\x00\x02\x04\x02\x01", "\x03\x03\x01\x00\x02\x02\x01\x01\x01\x01\x04\x05\x04\x03"} {
		f.Add([]byte(seed))
	}
	// THE CHECK ITSELF HAS TO BE ABLE TO FAIL: the plain machine refuses, so a row
	// saying it trusts, and one saying it refuses a list with the root, are caught.
	plain := debian(b)
	if closing := plain.with(map[string]string{debianBundle: list509(b.root)}); !contradicts(plain, b, trusts) ||
		!contradicts(closing, b, refuses) || contradicts(plain, b, unknown) {
		f.Fatal("a row that contradicts the program would go unnoticed")
	}
	f.Fuzz(func(t *testing.T, seed []byte) {
		w := drawn(b, seed)
		if got := answer(w.row(t)); contradicts(w, b, got) {
			fromFile, fromDirectory := w.reads()
			t.Errorf("the row says it %s, and this openssl reads %d certificates from its file and %d from its directory, "+
				"asked %v", got, len(fromFile), len(fromDirectory), *w.asked)
		}
	})
}

// The first lines of a program are text from outside, and so is the folder in them.
func FuzzWhatItPrintsIsReadWithoutTrustingIt(f *testing.F) {
	f.Add(modern+"\n"+sslFolder+"\n", "C:/Program Files/Git/ucrt64/bin/openssl.exe")
	f.Add("LibreSSL 3.3.6\r\nOPENSSLDIR: \"/private/etc/ssl\"\r\n", "/usr/bin/openssl")
	f.Add("OpenSSL\n\nOPENSSLDIR: \"", "")
	f.Add("OpenSSL 99999999999999999999.1\nOPENSSLDIR: N/A", `\\?\`)
	f.Fuzz(func(t *testing.T, printed, program string) {
		b := identityOf(program, printed)
		if strings.ContainsAny(b.folder, "\n") || !strings.Contains(printed, b.folder) || !strings.Contains(printed, b.name) {
			t.Errorf("%q was read as %+v", printed, b)
		}
		if b.major < 0 || b.minor < 0 {
			t.Errorf("%q was read as release %d.%d", printed, b.major, b.minor)
		}
		folder := onWindows(b.folder, program)
		if !strings.HasSuffix(folder, b.folder) {
			t.Errorf("the folder %q of %q became %q", b.folder, program, folder)
		}
		if file := within(folder, "cert.pem", "windows"); strings.Contains(file, "/") || !strings.HasSuffix(file, `\cert.pem`) {
			t.Errorf("the file in %q is written %q", folder, file)
		}
	})
}
