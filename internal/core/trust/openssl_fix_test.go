package trust

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// anOpenssl is the row the openssl probe writes when the file it reads refused
// the chain, and one with no file when path is empty.
func anOpenssl(instance, path string) report.TrustStore {
	s := aRefusedStore(report.RuntimeOpenSSL, instance, path)
	s.SelectedBy = []string{"PATH"}
	if path == "" {
		s.StoreForm = report.StoreSystem
	}
	return s
}

// THE CERTIFICATE GOES INTO THE FILE THIS openssl READS - ADR192, decided by the
// owner 2026-12-29: the append git, curl and python get.
func TestOpensslGetsTheAppendToTheFileItReads(t *testing.T) {
	for _, c := range []struct {
		name          string
		store         report.TrustStore
		machine       Machine
		command, says string
	}{
		{"on Linux", anOpenssl("/usr/bin/openssl", "/etc/ssl/certs/ca-certificates.crt"), posix(),
			`cat '<certificate.pem>' >> '/etc/ssl/certs/ca-certificates.crt'`, "update-ca-certificates"},
		{"on Windows", anOpenssl(`C:\Program Files\Git\usr\bin\openssl.exe`, `C:\Program Files\Git\usr\ssl\cert.pem`), aMachine(),
			`cmd /c copy /b "C:\Program Files\Git\usr\ssl\cert.pem"+"<certificate.pem>" "C:\Program Files\Git\usr\ssl\cert.pem"`,
			"an update of whatever installed the file"},
	} {
		fix, why := fixFor(c.store, true, false, c.machine)
		if fix == nil || why != "" {
			t.Fatalf("%s: no command (%q)", c.name, why)
		}
		if fix.Command != c.command {
			t.Errorf("%s: got %q, want %q", c.name, fix.Command, c.command)
		}
		if !fix.RequiresElevation || fix.Elevation == "" {
			t.Errorf("%s: a file outside this account's own files asks for no administrator: %+v", c.name, fix)
		}
		if !strings.Contains(fix.Caveat, c.says) || !strings.Contains(fix.Caveat, "every program reading this file") {
			t.Errorf("%s: the caveat is %q", c.name, fix.Caveat)
		}
	}
}

// NOTHING IS APPENDED WHERE NOTHING READS IT. An openssl that reads only a
// directory of hashed names gets a sentence saying what does put one there.
func TestOpensslReadingOnlyADirectoryGetsASentence(t *testing.T) {
	fix, why := fixFor(anOpenssl("/usr/bin/openssl", ""), true, false, posix())
	if fix != nil || why != hashedDirectoryOnly {
		t.Errorf("got %+v (%q)", fix, why)
	}
	expired := anOpenssl("/usr/bin/openssl", "")
	expired.TrustFailure = report.Expired
	if fix, why := fixFor(expired, true, false, posix()); fix != nil || why != "" {
		t.Errorf("an expired chain got %+v (%q)", fix, why)
	}
}
