package systemstore

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
)

// The pool a script's server is checked with over https - OBS259 - built from a
// store kept as files, on the same disk of maps as the Linux row.

// verifiesAgainst says whether a leaf signed by this authority verifies against
// the pool.
func verifiesAgainst(t *testing.T, pool *x509.CertPool, by issued) bool {
	t.Helper()
	_, err := aLeaf(t, by, leafOptions{}).Verify(x509.VerifyOptions{
		Roots: pool, CurrentTime: testClock, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// THE BUNDLE AND EVERY FILE IN BOTH DIRECTORIES, the way Go reads them - decided
// by the owner 2026-12-08. An authority held nowhere is the canary: if it
// verified too, the three above would prove nothing about the pool.
func TestTheScriptPoolIsTheBundleAndEveryDirectory(t *testing.T) {
	inBundle, inCerts, inPKI, nowhere := anAuthority(t, "bundle"), anAuthority(t, "certs"), anAuthority(t, "pki"), anAuthority(t, "nowhere")
	d := newDisk()
	d.files[debianBundle] = pemOf(inBundle.certificate)
	d.dirs[certsDir] = []string{certsDir + "/by-hand.pem", certsDir + "/dangling.pem"}
	d.files[certsDir+"/by-hand.pem"] = pemOf(inCerts.certificate)
	d.dirs[pkiDir] = []string{pkiDir + "/other.crt"}
	d.files[pkiDir+"/other.crt"] = pemOf(inPKI.certificate)

	pool, err := bundleRoots(d.source, d.list, linuxLayout)()
	if err != nil {
		t.Fatalf("the pool could not be built: %v", err)
	}
	if verifiesAgainst(t, pool, nowhere) {
		t.Fatal("an authority held nowhere verified against the pool, so the checks below prove nothing")
	}
	for name, by := range map[string]issued{"the bundle": inBundle, certsDir: inCerts, pkiDir: inPKI} {
		if !verifiesAgainst(t, pool, by) {
			t.Errorf("an authority in %s is missing from the pool", name)
		}
	}
}

// EVERYTHING THAT STOPS THE READ IS AN ERROR, never a smaller pool - a pool
// missing part of the store would blame the server's authority for a directory
// here that could not be read.
func TestTheScriptPoolIsNeverBuiltFromPartOfTheStore(t *testing.T) {
	denied := errors.New("permission denied")
	for _, c := range []struct {
		label string
		set   func(d *fakeDisk)
		want  string
	}{
		{"no bundle anywhere", func(*fakeDisk) {}, "there is no CA bundle"},
		{"a bundle that cannot be read", func(d *fakeDisk) { d.errs[debianBundle] = denied }, debianBundle},
		{"a directory that cannot be listed", func(d *fakeDisk) {
			d.files[debianBundle] = []byte{}
			d.dirErrs[pkiDir] = denied
		}, pkiDir},
	} {
		d := newDisk()
		c.set(d)
		pool, err := bundleRoots(d.source, d.list, linuxLayout)()
		if err == nil || pool != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: pool %v, error %v - want no pool and a reason naming %q", c.label, pool != nil, err, c.want)
		}
	}
	if _, err := bundleRoots(nil, nil, linuxLayout)(); err == nil {
		t.Error("a build with no way to read files built a pool")
	}
}
