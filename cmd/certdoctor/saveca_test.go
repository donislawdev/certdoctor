package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// --save-ca at the entry point - ADR166. Everything that can be refused
// without asking the stores is refused before the first connection, and a run
// that saved nothing says why.

// savingWorld wires the two --save-ca ports to a recorder: checked is every
// path asked about before the run with what it had to leave alone, refuse is
// what the check answers, and saved counts the writes.
type savingWorld struct {
	checked []string
	keep    []output.Kept
	refuse  error
	saved   int
}

func (w *savingWorld) adjust(e *environment) {
	e.checkCertificate = func(path string, keep []output.Kept) error {
		w.checked = append(w.checked, path)
		w.keep = keep
		return w.refuse
	}
	e.saveCertificate = func(string, []byte, []output.Kept) error {
		w.saved++
		return nil
	}
}

func TestSaveCAIsRefusedBeforeTheRunWhenItNamesNoUsableFile(t *testing.T) {
	windows := func(e *environment) { e.platform.OS = "windows" }
	for _, c := range []struct {
		name   string
		args   []string
		adjust func(*environment)
		refuse error
		says   string
	}{
		{"no path", []string{"--save-ca", ""}, nil, nil, "--save-ca was given no path"},
		{"a dash", []string{"--save-ca", "-"}, nil, nil, "a dash would send the certificate to standard output"},
		{"a path no Windows command can carry", []string{"--save-ca", "ca%1.pem"}, windows, nil, "one of % \" $ `"},
		{"a file the check refuses", []string{"--save-ca", "ca.pem"}, nil, errors.New("ca.pem is not one PEM certificate"),
			"--save-ca: ca.pem is not one PEM certificate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := &savingWorld{refuse: c.refuse}
			h := invokeAdjusted(nil, report.PrivilegeUnknown, func(e *environment) {
				world.adjust(e)
				if c.adjust != nil {
					c.adjust(e)
				}
			}, append([]string{"https://example.com"}, c.args...)...)
			if h.code != exitcode.Config {
				t.Errorf("ended with %s, want %s: %s", h.code.Name(), exitcode.Config.Name(), h.stderr.String())
			}
			if !strings.Contains(h.stderr.String(), c.says) {
				t.Errorf("standard error does not say %q: %s", c.says, h.stderr.String())
			}
			// NOTHING RAN: no report, and nothing written.
			if h.stdout.Len() != 0 || len(h.written) != 0 || world.saved != 0 {
				t.Errorf("a refused --save-ca still produced a report or a file")
			}
		})
	}
}

func TestSaveCAIsCheckedAgainstTheFilesThisMachineAlreadyNames(t *testing.T) {
	world := &savingWorld{}
	variables := map[string]string{
		"NODE_EXTRA_CA_CERTS": "extra.pem",
		"HTTPS_PROXY":         "http://proxy.example:8080",
		"SSL_CERT_FILE":       "",
	}
	h := invokeAdjusted(variables, report.PrivilegeUnknown, world.adjust,
		"https://example.com", "--out", "report.json", "--save-ca", "ca.pem")
	if len(world.checked) != 1 || !filepath.IsAbs(world.checked[0]) || filepath.Base(world.checked[0]) != "ca.pem" {
		t.Fatalf("the path was checked as %v, want once and in full", world.checked)
	}
	byWhom := map[string]output.Kept{}
	for _, k := range world.keep {
		byWhom[k.By] = k
	}
	for by, base := range map[string]string{
		"the file --out writes the report to": "report.json",
		"the file NODE_EXTRA_CA_CERTS names":  "extra.pem",
	} {
		k, found := byWhom[by]
		if !found || !filepath.IsAbs(k.Path) || filepath.Base(k.Path) != base || k.AsWritten {
			t.Errorf("%s is not kept as a full local path: %+v", by, k)
		}
	}
	if k := byWhom["the file HTTPS_PROXY names"]; k.Path != "http://proxy.example:8080" || !k.AsWritten {
		t.Errorf("an address is looked at on the disk rather than compared as written: %+v", k)
	}
	if _, found := byWhom["the file SSL_CERT_FILE names"]; found {
		t.Error("a variable set to nothing is kept as if it named a file")
	}
	// The world has no trust probes, so nothing was trusted and nothing saved -
	// and the run says so rather than ending in silence.
	if world.saved != 0 {
		t.Errorf("a run with no store that trusts anything saved %d file(s)", world.saved)
	}
	if !strings.Contains(h.stderr.String(), trust.UnsavedPrefix) {
		t.Errorf("a run that saved nothing does not say so: %s", h.stderr.String())
	}
	plain := invokeIn(variables, report.PrivilegeUnknown, "https://example.com", "--out", "report.json")
	if h.code != plain.code {
		t.Errorf("saving nothing changed the exit code from %s to %s", plain.code.Name(), h.code.Name())
	}
}

func TestWhatSaveCADidIsSaidOnStandardError(t *testing.T) {
	var stderr strings.Builder
	env := environment{stderr: &stderr}
	written := &authoritySave{path: "/home/jdoe/ca.pem", saved: true, from: "system-store CurrentUser", size: 1302}
	if f := written.tell(env, nil); f != nil {
		t.Errorf("a written file ended the run with %v", f)
	}
	if want := "the certificate of the authority system-store CurrentUser trusts was saved to /home/jdoe/ca.pem, 1302 bytes"; !strings.Contains(stderr.String(), want) {
		t.Errorf("standard error says %q, want %q", stderr.String(), want)
	}

	failed := &authoritySave{path: "/home/jdoe/ca.pem", err: errors.New("the disk is full")}
	if f := failed.tell(env, nil); f == nil || f.code != exitcode.IO || f.message != trust.UnsavedPrefix+"the disk is full" {
		t.Errorf("a failed write ends the run with %+v, want IO and its reason", f)
	}

	stderr.Reset()
	noted := report.Report{Notes: []report.Note{{Kind: report.NoteSkipped, Layer: "L5", Detail: trust.UnsavedPrefix + "nothing here"}}}
	if f := (&authoritySave{}).tell(env, &noted); f != nil || !strings.Contains(stderr.String(), trust.UnsavedPrefix+"nothing here") {
		t.Errorf("the layer's note is not repeated on standard error: %q, %v", stderr.String(), f)
	}

	stderr.Reset()
	var none *authoritySave
	if f := none.tell(env, &noted); f != nil || stderr.Len() != 0 {
		t.Errorf("a run not given --save-ca said something about it: %q", stderr.String())
	}
}

// The port the trust layer is given writes one PEM certificate, leaves alone
// the files known before the run and the ones the layer names, and records
// what it did for tell - or, failing, the reason, so the run ends with it.
func TestThePortTheTrustLayerSavesThroughWritesOnePEMCertificate(t *testing.T) {
	var got struct {
		path string
		data []byte
		keep []output.Kept
	}
	refuse := error(nil)
	env := environment{saveCertificate: func(path string, data []byte, keep []output.Kept) error {
		got.path, got.data, got.keep = path, data, keep
		return refuse
	}}
	before := []output.Kept{{Path: "/srv/report.json", By: "the file --out writes the report to"}}
	s := &authoritySave{path: "/srv/ca.pem", keep: before, env: env}
	authority := report.Anchor{DER: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, FingerprintSHA256: strings.Repeat("a", 64)}

	path, err := s.port()(authority, "system-store CurrentUser", []string{"/etc/ssl/certs/ca-certificates.crt"})
	if err != nil || path != "/srv/ca.pem" || got.path != "/srv/ca.pem" {
		t.Fatalf("the port answered %q, %v and wrote to %q", path, err, got.path)
	}
	if !strings.HasPrefix(string(got.data), "-----BEGIN CERTIFICATE-----\n") || strings.Count(string(got.data), "BEGIN") != 1 {
		t.Errorf("the port did not write one PEM certificate: %q", got.data)
	}
	if len(got.keep) != 2 || got.keep[1].By != "a file a trust store in this report reads" || len(s.keep) != 1 {
		t.Errorf("the files to leave alone are %+v, and the list kept for the run became %+v", got.keep, s.keep)
	}
	if !s.saved || s.from != "system-store CurrentUser" || s.size != len(got.data) {
		t.Errorf("the port did not record the write: %+v", s)
	}

	refuse = errors.New("the disk is full")
	failed := &authoritySave{path: "/srv/ca.pem", env: env}
	if _, err := failed.port()(authority, "x", nil); err == nil || !errors.Is(failed.err, refuse) || failed.saved {
		t.Errorf("a failed write answered %v and left %+v", err, failed)
	}
	var none *authoritySave
	if none.port() != nil {
		t.Error("a run not given --save-ca hands the layer a port")
	}
}

// A run that saved nothing says why even when the layer did not: a report
// with no note of its own, a walk that never finished, and a run that ends
// with a fault of its own after a failed write, which says both.
func TestARunThatSavedNothingSaysWhyWhateverEndedIt(t *testing.T) {
	var stderr strings.Builder
	env := environment{stderr: &stderr}
	silent := report.Report{}
	if f := (&authoritySave{}).tell(env, &silent); f != nil ||
		!strings.Contains(stderr.String(), trust.UnsavedPrefix+"the trust layer did not say why") {
		t.Errorf("a report without the layer's note: %q, %v", stderr.String(), f)
	}
	stderr.Reset()
	if f := (&authoritySave{}).tell(env, nil); f != nil ||
		!strings.Contains(stderr.String(), trust.UnsavedPrefix+"the run ended without a report to say why") {
		t.Errorf("a walk that did not finish: %q, %v", stderr.String(), f)
	}
	stderr.Reset()
	(&authoritySave{err: errors.New("the disk is full")}).tellBeside(env)
	if !strings.Contains(stderr.String(), trust.UnsavedPrefix+"the disk is full") {
		t.Errorf("a failed write beside the run's own fault is not said: %q", stderr.String())
	}
}
