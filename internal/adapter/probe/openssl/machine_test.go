package openssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/big"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is the machine the tests of this package run on: a disk made of text,
// and an openssl that answers by the rules probe S52 measured. THE PROGRAM IS A
// MODEL AND NOT A LIST OF ANSWERS, so a test says where an openssl really reads
// and the row has to find out.

func atNoon() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) }

// spelled is one spelling for a path, so the disk is the same on Windows and Linux.
func spelled(name string) string { return path.Clean(strings.ReplaceAll(name, `\`, "/")) }

var errBlocked = errors.New("blocked by a test")

// world is one machine as a test describes it.
type world struct {
	platform string
	// files are the texts on the disk, shut the paths that cannot be opened, and
	// links where a path leads.
	files map[string]string
	shut  map[string]bool
	links map[string]string
	// path is PATH, and program what the openssl on it says and does.
	path    []string
	program program
	env     Environment
	chain   [][]byte
	// asked is every command a program was started with.
	asked *[]string
	// withheld are the variables it was started without.
	withheld *[]string
}

// program is one openssl: what it prints, and which list it really reads.
type program struct {
	version, folder string
	file, directory string
	// system says it asks the platform after its own list refuses.
	system bool
	// failing and code stop the question that begins with the key.
	failing map[string]error
	code    map[string]int
}

func (w world) source(name string) (io.ReadCloser, error) {
	name = spelled(name)
	if w.shut[name] {
		return nil, errBlocked
	}
	text, there := w.files[w.led(name)]
	if !there {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(text)), nil
}

func (w world) led(name string) string {
	if to := w.links[spelled(name)]; to != "" {
		return to
	}
	return spelled(name)
}

func (w world) list(directory string) ([]string, error) {
	directory = spelled(directory)
	if w.shut[directory] {
		return nil, errBlocked
	}
	var there []string
	for _, name := range slices.Sorted(maps.Keys(w.files)) {
		if path.Dir(name) == directory {
			there = append(there, name)
		}
	}
	if there == nil {
		return nil, fs.ErrNotExist
	}
	return there, nil
}

// run is the model of the program.
func (w world) run(_ context.Context, executable string, args ...string) (probe.Output, error) {
	*w.asked = append(*w.asked, executable+" "+strings.Join(args, " "))
	if err := w.program.failing[args[0]]; err != nil {
		return probe.Output{}, err
	}
	if code := w.program.code[args[0]]; code != 0 {
		return probe.Output{ExitCode: code}, nil
	}
	if args[0] == "version" {
		return probe.Output{Stdout: w.program.version + "\n" + w.program.folder + "\n"}, nil
	}
	fromFile, fromDirectory := w.reads()
	accepted := fromFile
	if args[1] == onlyTheDirectory {
		accepted = fromDirectory
	}
	question := certificatesIn(w.files[w.led(args[len(args)-1])])
	if len(question) == 0 || !slices.Contains(accepted, question[0]) {
		return probe.Output{ExitCode: 2}, nil
	}
	return probe.Output{}, nil
}

// reads are the certificates this openssl reads: from its file, which one damaged
// certificate empties, and from the hashed names of its directories.
func (w world) reads() (fromFile, fromDirectory []string) {
	name, directories := w.program.file, []string{w.program.directory}
	if w.env.CertFile != nil && !w.program.system {
		name = *w.env.CertFile
	}
	if w.env.CertDir != nil && !w.program.system {
		separator := ":"
		if w.platform == "windows" {
			separator = ";"
		}
		directories = strings.Split(*w.env.CertDir, separator)
	}
	if name != "" {
		fromFile = certificatesIn(w.files[w.led(name)])
	}
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		names, _ := w.list(directory)
		for _, name := range names {
			if base := path.Base(name); len(base) == 10 && strings.HasSuffix(base, ".0") {
				fromDirectory = append(fromDirectory, certificatesIn(w.files[name])...)
			}
		}
	}
	return fromFile, fromDirectory
}

// certificatesIn reads a list the way OpenSSL does: every label it knows, and
// nothing at all when one certificate is damaged.
func certificatesIn(text string) []string {
	var out []string
	for rest := []byte(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return out
		}
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE":
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil
			}
			out = append(out, string(block.Bytes))
		case "TRUSTED CERTIFICATE":
			out = append(out, "with settings: "+string(block.Bytes))
		}
	}
}

// rows is what the probe writes on this machine, each row held to the contract.
func (w world) rows(t *testing.T) []report.TrustStore {
	t.Helper()
	w.env.Platform = w.platform
	start := func(withheld ...string) probe.Runner {
		*w.withheld = withheld
		return w.run
	}
	resolve := func(name string) (string, error) { return w.led(name), nil }
	disk := file.Disk{Source: w.source, Resolve: resolve, Files: w.list}
	stores, err := Probe(disk, start, w.path, w.env, atNoon)(context.Background(), w.chain)
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	for _, store := range stores {
		if (store.TrustsPresentedChain == nil) != (store.NotAssessed != "") {
			t.Fatalf("a row that answers has no sentence, and one that does not has: %+v", store)
		}
	}
	return stores
}

// row is the only row the probe writes.
func (w world) row(t *testing.T) report.TrustStore {
	t.Helper()
	rows := w.rows(t)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want one: %+v", len(rows), rows)
	}
	return rows[0]
}

// with is this machine with these files too, "" taking one away.
func (w world) with(files map[string]string) world {
	w.files = maps.Clone(w.files)
	for name, text := range files {
		if text == "" {
			delete(w.files, spelled(name))
			continue
		}
		w.files[spelled(name)] = text
	}
	return w
}

// The answers a row can give.
const (
	trusts  = "trusts"
	refuses = "refuses"
	unknown = "unknown"
)

func answer(store report.TrustStore) string {
	switch {
	case store.TrustsPresentedChain == nil:
		return unknown
	case *store.TrustsPresentedChain:
		return trusts
	}
	return refuses
}

// bench is what the server of the tests sends, and the authorities behind it.
type bench struct{ root, inter, leaf, other []byte }

func newBench(t testing.TB) bench {
	t.Helper()
	root, rootKey := mint(t, "certdoctor test root", 1, nil, nil)
	inter, interKey := mint(t, "certdoctor test intermediate", 2, root, rootKey)
	leaf, _ := mint(t, "partner.test", 3, inter, interKey)
	other, _ := mint(t, "certdoctor unrelated root", 4, nil, nil)
	return bench{root: root, inter: inter, leaf: leaf, other: other}
}

// chain is what the server sends, its leaf and the authority under the root.
func (b bench) chain() [][]byte { return [][]byte{b.leaf, b.inter} }

// mint makes one certificate under parent, or a self-signed one without it.
func mint(t testing.TB, name string, serial int64, parent []byte, parentKey *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: atNoon().Add(-time.Hour), NotAfter: atNoon().Add(time.Hour), BasicConstraintsValid: true,
		IsCA: serial != 3, DNSNames: []string{"partner.test"}}
	issuer, signer := template, key
	if parent != nil {
		if issuer, err = x509.ParseCertificate(parent); err != nil {
			t.Fatalf("no issuer: %v", err)
		}
		signer = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	return der, key
}

// block is certificates as one PEM text under one label.
func block(label string, ders ...[]byte) string {
	var b strings.Builder
	for _, der := range ders {
		_ = pem.Encode(&b, &pem.Block{Type: label, Bytes: der})
	}
	return b.String()
}

func list509(ders ...[]byte) string { return block("CERTIFICATE", ders...) }

// damaged is a certificate somebody cut short.
func damaged() string { return block("CERTIFICATE", []byte("not a certificate")) }

// trustedFor is a certificate under OpenSSL's own label, with a list of uses after
// it - the shape of the directory SUSE writes.
func trustedFor(der []byte) string {
	return block("TRUSTED CERTIFICATE", append(slices.Clone(der), 0x30, 0x00))
}

// release is os-release of a distribution.
func releaseOf(id string) string { return fmt.Sprintf("NAME=test\nID=%q\n", id) }

const modern, sslFolder = "OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)", `OPENSSLDIR: "/etc/ssl"`

// debian is a Linux machine with a file and a hashed directory, as Debian, Alpine
// and Arch keep them, holding the unrelated root.
func debian(b bench) world {
	return world{
		platform: "linux",
		files: map[string]string{
			"/usr/bin/openssl":                   "a program",
			"/etc/os-release":                    releaseOf("debian"),
			"/etc/ssl/certs/ca-certificates.crt": list509(b.other),
			"/etc/ssl/certs/0a1b2c3d.0":          list509(b.other),
		},
		links:   map[string]string{"/etc/ssl/cert.pem": "/etc/ssl/certs/ca-certificates.crt"},
		path:    []string{"/usr/bin"},
		program: program{version: modern, folder: sslFolder, file: "/etc/ssl/cert.pem", directory: "/etc/ssl/certs"},
		chain:   b.chain(),
		asked:   new([]string), withheld: new([]string),
	}
}
