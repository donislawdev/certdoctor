package probe

import (
	"bytes"
	"encoding/pem"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// labelled is one block of PEM under a label.
func labelled(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

// dersOf are the bytes of every certificate in a bundle, in order.
func dersOf(bundle []byte) []string {
	var out []string
	eachBlock(bundle, func(block *pem.Block) { out = append(out, string(block.Bytes)) })
	return out
}

func TestEachCertificateIsKeptOnceUnderOneLabel(t *testing.T) {
	list := slices.Concat([]byte("a line before\n"), labelled(pemCertificate, []byte("one")), labelled(pemOldLabel, []byte("two")),
		labelled("PRIVATE KEY", []byte("secret")), labelled(pemTrusted, []byte("settings")), labelled(pemCertificate, []byte("one")))
	bundle := EachOnce([][]byte{[]byte("zero"), []byte("two")}, list, nil, labelled(pemCertificate, []byte("three")))
	if got, want := dersOf(bundle), []string{"zero", "two", "one", "three"}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	if bytes.Contains(bundle, []byte("X509")) || bytes.Contains(bundle, []byte("PRIVATE")) {
		t.Errorf("the bundle carries another label than one certificate has: %s", bundle)
	}
	if empty := EachOnce(nil); len(empty) != 0 {
		t.Errorf("nothing became %q", empty)
	}
}

func TestACertificateUnderOpenSSLsLabelLosesItsSettings(t *testing.T) {
	anchor, _ := anchorAndLeaf(t)
	der := []byte(dersOf(anchor)[0])
	withSettings := append(slices.Clone(der), 0x30, 0x02, 0x05, 0x00)
	list := slices.Concat(anchor, labelled(pemTrusted, withSettings), labelled(pemTrusted, []byte("not DER at all")))
	if got := dersOf(TrustedCertificates(list)); !slices.Equal(got, []string{string(der)}) {
		t.Errorf("got %d certificates, want the one under the label and nothing after it", len(got))
	}
	if got := TrustedCertificates(anchor); len(got) != 0 {
		t.Errorf("an ordinary certificate was read as one with settings: %q", got)
	}
}

// Files from a disk are text from outside, however damaged.
func FuzzAListOfCertificatesIsReadWhateverItHolds(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("-----BEGIN TRUSTED CERTIFICATE-----\nMAA=\n-----END TRUSTED CERTIFICATE-----\r\n"))
	f.Add([]byte("-----BEGIN X509 CERTIFICATE-----\nQUJD"))
	f.Add([]byte{0xef, 0xbb, 0xbf, '-', '-'})
	f.Fuzz(func(t *testing.T, list []byte) {
		once := EachOnce(nil, list)
		kept := dersOf(once)
		if len(slices.Compact(slices.Sorted(slices.Values(kept)))) != len(kept) {
			t.Errorf("a certificate of %q was kept twice", list)
		}
		if again := EachOnce(nil, once, list); !bytes.Equal(again, once) {
			t.Errorf("reading %q again gave another list", list)
		}
		for _, der := range dersOf(TrustedCertificates(list)) {
			if der == "" {
				t.Errorf("a certificate of no bytes was read from %q", list)
			}
		}
	})
}

func TestTheDirectoriesOpenSSLLooksIn(t *testing.T) {
	text := func(s string) *string { return &s }
	for _, c := range []struct {
		name     string
		named    *string
		platform string
		want     []string
		relative string
	}{
		{"no variable", nil, "linux", []string{"/own"}, ""},
		{"a variable set to nothing", text(""), "linux", nil, ""},
		{"two and an empty entry", text("/a::/b"), "linux", []string{"/a", "/b"}, ""},
		{"a semicolon is part of a name on Linux", text("/a;b"), "linux", []string{"/a;b"}, ""},
		{"two on Windows", text(`C:\a;D:/b;\\server\c`), "windows", []string{`C:\a`, "D:/b", `\\server\c`}, ""},
		{"the first relative one is named", text("/a:one:two"), "linux", []string{"/a"}, "one"},
	} {
		dirs, relative := HashedDirectories(c.named, "/own", c.platform)
		if !slices.Equal(dirs.Paths, c.want) || relative != c.relative {
			t.Errorf("%s: got %q and %q, want %q and %q", c.name, dirs.Paths, relative, c.want, c.relative)
		}
		if dirs.EntryCeiling != LinuxCADirectories.EntryCeiling || dirs.ByteCeiling != LinuxCADirectories.ByteCeiling {
			t.Errorf("%s: the directories are read without the ceilings: %+v", c.name, dirs)
		}
	}
}

func TestTheEntryAskedAboutIsOneOpenSSLCanOpen(t *testing.T) {
	d := newDisk()
	d.dirs[certsDir] = []string{certsDir + "/company.crt", certsDir + "/0a1b2c3d.0", certsDir + "/0a1b2c3d.1", certsDir + "/deadbeef.0"}
	d.files[certsDir+"/company.crt"] = []byte("wanted")
	d.files[certsDir+"/0a1b2c3d.0"] = []byte("another")
	d.files[certsDir+"/deadbeef.0"] = []byte("wanted")
	dirs := CADirectories{Paths: []string{"/nowhere", certsDir}}
	holds := func(want string) func([]byte) bool {
		return func(text []byte) bool { return strings.Contains(string(text), want) }
	}
	for want, entry := range map[string]string{"wanted": "/deadbeef.0", "": "/0a1b2c3d.0"} {
		if got := HashedEntry(d.source, d.list, dirs, holds(want)); got != certsDir+entry {
			t.Errorf("asked for %q and got %q, want %q", want, got, entry)
		}
	}
	if got := HashedEntry(d.source, d.list, dirs, holds("missing")); got != "" {
		t.Errorf("found %q, which nothing holds", got)
	}
	shut := func(string) (io.ReadCloser, error) { return nil, fs.ErrPermission }
	if got := HashedEntry(shut, d.list, dirs, holds("")); got != "" {
		t.Errorf("found %q on a disk nothing can be read from", got)
	}
}
