package carrier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is the machine the tests of this package run on: a disk made of
// text, and the certificates on it.

func atNoon() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) }

// p is a path as this system writes it, so one table reads the same on Windows
// and on Linux.
func p(path string) string { return filepath.FromSlash(path) }

// disk is the files of a machine by their whole paths, those that cannot be
// opened, those that open and cannot be read to the end, and where its links
// lead.
type disk struct {
	files       map[string]string
	shut, stuck map[string]bool
	links       map[string]string
}

var errBlocked = errors.New("blocked by a test")

func (d disk) source(path string) (io.ReadCloser, error) {
	path = p(path)
	if d.shut[path] {
		return nil, errBlocked
	}
	text, there := d.files[path]
	if !there {
		return nil, fs.ErrNotExist
	}
	if d.stuck[path] {
		return io.NopCloser(io.MultiReader(strings.NewReader(text), iotest.ErrReader(errBlocked))), nil
	}
	return io.NopCloser(strings.NewReader(text)), nil
}

func (d disk) resolve(path string) (string, error) {
	if to := d.links[path]; to != "" {
		return to, nil
	}
	return path, nil
}

// list gives whole paths, the way the port of internal/adapter/file does.
func (d disk) list(dir string) ([]string, error) {
	var there []string
	for path := range d.files {
		if filepath.Dir(path) == p(dir) {
			there = append(there, path)
		}
	}
	if there == nil {
		return nil, fs.ErrNotExist
	}
	return there, nil
}

// directories is the other half of a directory, whole paths too.
func (d disk) directories(dir string) ([]string, error) {
	there := map[string]bool{}
	for path := range d.files {
		if rest, under := strings.CutPrefix(path, p(dir)+string(filepath.Separator)); under {
			if name, _, deeper := strings.Cut(rest, string(filepath.Separator)); deeper {
				there[filepath.Join(p(dir), name)] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(there)), nil
}

func (d disk) ports() file.Disk {
	return file.Disk{Source: d.source, Resolve: d.resolve, Files: d.list, Directories: d.directories}
}

// world is one machine as a test describes it.
type world struct {
	disk
	platform string
	dirs     []string
	vars     []string
	chain    [][]byte
}

// with is the machine with these files too, "" taking one away.
func (w world) with(files map[string]string) world {
	w.files = maps.Clone(w.files)
	for path, text := range files {
		if text == "" {
			delete(w.files, p(path))
			continue
		}
		w.files[p(path)] = text
	}
	return w
}

// set gives the machine these variables, one it has already taking the new value.
func (w world) set(vars ...string) world {
	names := map[string]bool{}
	for _, v := range vars {
		name, _, _ := strings.Cut(v, "=")
		names[name] = true
	}
	w.vars = slices.DeleteFunc(slices.Clone(w.vars), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return names[name]
	})
	w.vars = append(w.vars, vars...)
	return w
}

// rows is what the probe writes on this machine, each row held to the contract.
func (w world) rows(t *testing.T) []report.TrustStore {
	t.Helper()
	env := Environment{Platform: w.platform, Variables: w.vars}
	stores, err := Probe(w.ports(), w.dirs, env, atNoon)(context.Background(), w.chain)
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	for _, store := range stores {
		if store.SelectedBy == nil || (store.TrustsPresentedChain == nil) != (store.NotAssessed != "") {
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

// The answers a row can give, in the letters of probe S48, with ? for none.
const (
	trusts  = "T"
	refuses = "N"
	unknown = "?"
	notAny  = "off"
)

func answer(store report.TrustStore) string {
	switch {
	case store.VerificationOff != nil:
		return notAny
	case store.TrustsPresentedChain == nil:
		return unknown
	case *store.TrustsPresentedChain:
		return trusts
	}
	return refuses
}

// bench is what the servers of the tests send, and the authorities behind them.
type bench struct {
	root, inter, leaf, other []byte
	// loose is a certificate the root signed that names no key of its authority,
	// which breaks a strict rule of OpenSSL's.
	loose []byte
}

func newBench(t *testing.T) bench {
	t.Helper()
	root, rootKey := mint(t, "certdoctor test root", 1, nil, nil, true)
	inter, interKey := mint(t, "certdoctor test intermediate", 2, root, rootKey, true)
	leaf, _ := mint(t, "partner.test", 3, inter, interKey, false)
	other, _ := mint(t, "certdoctor unrelated root", 4, nil, nil, true)
	return bench{root: root, inter: inter, leaf: leaf, other: other, loose: withoutKeyID(t, root, rootKey)}
}

// mint makes one certificate under parent, or a self-signed one when parent is
// nil.
func mint(t *testing.T, name string, serial int64, parentDER []byte, parentKey *ecdsa.PrivateKey,
	isCA bool) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	template := templateFor(name, serial, isCA)
	parent, signer := template, key
	if parentDER != nil {
		if parent, err = x509.ParseCertificate(parentDER); err != nil {
			t.Fatalf("no issuer: %v", err)
		}
		signer = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	return der, key
}

func templateFor(name string, serial int64, isCA bool) *x509.Certificate {
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: atNoon().Add(-time.Hour), NotAfter: atNoon().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	if !isCA {
		template.DNSNames = []string{name}
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return template
}

// withoutKeyID is a server's certificate straight under the root, issued as if
// the root had no key identifier.
func withoutKeyID(t *testing.T, rootDER []byte, rootKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("no root: %v", err)
	}
	root.SubjectKeyId = nil
	template := templateFor("partner.test", 5, false)
	der, err := x509.CreateCertificate(rand.Reader, template, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	return der
}

func pemOf(ders ...[]byte) string {
	var text strings.Builder
	for _, der := range ders {
		_ = pem.Encode(&text, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return text.String()
}

// probeCase is one machine built on another, and the row it should come to.
type probeCase struct {
	name string
	// files go on top of the machine's, vars after its variables.
	files map[string]string
	vars  []string
	// own is what the program's own list holds: root, inter, junk or, when it is
	// empty, an authority that signed nothing here.
	own string
	// loose sends the certificate that breaks a strict rule.
	loose bool
	// shut cannot be opened, and stuck cannot be read to its end.
	shut, stuck string
	want        want
}

// runs asks the probe about every case, each on a machine of its own.
func runs(t *testing.T, b bench, base world, list string, cases []probeCase) {
	t.Helper()
	held := map[string]string{"root": pemOf(b.other, b.root), "inter": pemOf(b.other, b.inter), "junk": "no certificate here\n",
		"": pemOf(b.other)}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := base.with(map[string]string{list: held[c.own]}).with(c.files).set(c.vars...)
			w.chain = [][]byte{b.leaf, b.inter}
			if c.loose {
				w.chain = [][]byte{b.loose}
			}
			w.shut, w.stuck = map[string]bool{p(c.shut): true}, map[string]bool{p(c.stuck): true}
			c.want.check(t, w.row(t))
		})
	}
}

// want is what one case expects of the only row: its answer, the file it judged,
// the settings that chose it after PATH, and words of its sentence.
type want struct {
	answer string
	path   string
	by     []string
	says   string
}

func (w want) check(t *testing.T, store report.TrustStore) {
	t.Helper()
	if got := answer(store); got != w.answer {
		t.Errorf("the row answers %s, want %s: %+v", got, w.answer, store)
	}
	if w.path != "" && filepath.ToSlash(store.StorePath) != w.path {
		t.Errorf("the row judged %q, want %q", store.StorePath, w.path)
	}
	if w.path != "" && store.StoreForm != report.StoreFile {
		t.Errorf("a row on a file says %q", store.StoreForm)
	}
	if by := append([]string{"PATH"}, w.by...); w.path != "" && !slices.Equal(store.SelectedBy, by) {
		t.Errorf("the list was chosen by %q, want %q", store.SelectedBy, by)
	}
	if !strings.Contains(store.NotAssessed, w.says) {
		t.Errorf("the row says %q, want it to say %q", store.NotAssessed, w.says)
	}
}
