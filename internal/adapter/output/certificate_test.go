package output

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// --save-ca - ADR166. A trust store named by mistake holds every certificate
// somebody trusts, and the one rule standing between it and a single
// certificate written over it is CertificateDestination. Every refusal below
// has an accepted twin, so a rule that refused everything fails as surely as
// one that refused nothing.

// aPEM is one certificate as PEM. Nothing here parses the DER inside, so the
// bytes only have to differ between two certificates.
func aPEM(marker byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01, marker}})
}

func TestASavedCertificateReplacesOnlyAFileThatIsOneCertificate(t *testing.T) {
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x00}})
	withHeaders := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes: []byte{0x30, 0x00}})
	cases := []struct {
		name     string
		existing []byte // nil: nothing is there
		refused  bool
	}{
		{"nothing is there", nil, false},
		{"one certificate, as an earlier run saved it", aPEM(1), false},
		{"one certificate between blank lines and CRLF", append([]byte("\r\n\r\n"), bytes.ReplaceAll(aPEM(1), []byte("\n"), []byte("\r\n"))...), false},
		{"two certificates, as a bundle holds them", append(aPEM(1), aPEM(2)...), true},
		{"a damaged certificate and a whole one after it", append(aPEM(1)[:32:32], append([]byte("\n"), aPEM(2)...)...), true},
		{"a private key", key, true},
		{"words before the certificate", append([]byte("Bag Attributes\n"), aPEM(1)...), true},
		{"words after the certificate", append(aPEM(1), []byte("# trailing\n")...), true},
		{"a certificate block with headers", withHeaders, true},
		{"an empty file", []byte{}, true},
		{"one certificate past the size read", append(aPEM(1), bytes.Repeat([]byte(" "), maxCertificateFile)...), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "ca.pem")
			if c.existing != nil {
				if err := os.WriteFile(path, c.existing, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			saved := aPEM(9)
			err := WriteCertificate(path, saved, nil)
			if c.refused != (err != nil) {
				t.Fatalf("refused %v, want %v: %v", err != nil, c.refused, err)
			}
			got, readErr := os.ReadFile(path)
			want := saved
			if c.refused {
				want = c.existing
				if !strings.Contains(err.Error(), "is not one PEM certificate") {
					t.Errorf("the refusal does not say what the file is not: %v", err)
				}
			}
			if readErr != nil || !bytes.Equal(got, want) {
				t.Errorf("the file holds %q, want %q (%v)", got, want, readErr)
			}
			if leftovers, _ := filepath.Glob(filepath.Join(directory, ".certdoctor-certificate-*")); len(leftovers) > 0 {
				t.Errorf("a temporary file stayed behind: %v", leftovers)
			}
		})
	}
}

func TestADirectoryIsNoPlaceForACertificate(t *testing.T) {
	directory := t.TempDir()
	err := CertificateDestination(directory, nil)
	if err == nil || !strings.Contains(err.Error(), "no name to write the certificate under") {
		t.Errorf("a directory was not refused in the certificate's own words: %v", err)
	}
	if err := CertificateDestination(filepath.Join(directory, "ca.pem"), nil); err != nil {
		t.Errorf("a new file in that directory was refused: %v", err)
	}
}

func TestACertificateIsNeverWrittenOverAFileSomethingElseReads(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(path, aPEM(1), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "extra.pem")
	if err := os.Link(path, link); err != nil {
		t.Skipf("this file system makes no hard links: %v", err)
	}
	other := filepath.Join(directory, "other.pem")

	spelled := filepath.Join(directory, ".", "ca.pem")
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		spelled = filepath.Join(directory, "CA.PEM")
	}
	cases := []struct {
		name    string
		kept    Kept
		refused bool
	}{
		{"the same path spelled another way", Kept{Path: spelled, By: "the file SSL_CERT_FILE names"}, true},
		{"a hard link to it", Kept{Path: link, By: "the file NODE_EXTRA_CA_CERTS names"}, true},
		{"the link, compared as written only", Kept{Path: link, By: "a remote file", AsWritten: true}, false},
		{"another file", Kept{Path: other, By: "the file --out writes the report to"}, false},
		{"nothing named", Kept{By: "an unset variable"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CertificateDestination(path, []Kept{c.kept})
			if c.refused != (err != nil) {
				t.Fatalf("refused %v, want %v: %v", err != nil, c.refused, err)
			}
			if c.refused && !strings.Contains(err.Error(), "is also "+c.kept.By) {
				t.Errorf("the refusal does not say whose file it is: %v", err)
			}
		})
	}
}

func TestASavedCertificateCanBeReadByTheAccountThatRunsTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows takes no Unix mode, and the file inherits its folder's access list")
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := WriteCertificate(path, aPEM(1), nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// The twin of the report's 0600: the report is private, the certificate is
	// public and may be read by another account.
	if mode := info.Mode().Perm(); mode != certificatePermissions || mode == reportPermissions {
		t.Errorf("the certificate is mode %o, want %o", mode, certificatePermissions)
	}
}
