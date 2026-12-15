package render

import (
	"reflect"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// A program that checks no certificate names the setting and its place on
// every surface - ADR169, schema 2.8 - and --from reads both back. The other
// row of the layer carries the member as null, never missing, and a setting
// that is not text is refused by the validator, so the schema checks the
// member rather than merely allowing it.
func TestAProgramThatChecksNothingIsNamedOnEverySurfaceAndReadBack(t *testing.T) {
	off := &report.VerificationOff{Setting: "http.sslVerify", File: `C:\Users\jdoe\.gitconfig`}
	finding := report.Finding{
		Kind: report.FindingTrustStore,
		Summary: `git C:\Program Files\Git\cmd\git.exe checks no certificate: http.sslVerify is false in ` +
			`C:\Users\jdoe\.gitconfig, git's global configuration`,
		Source: report.SourceDetected,
		TrustStore: &report.TrustStore{
			Runtime:         "git",
			Instance:        `C:\Program Files\Git\cmd\git.exe`,
			StoreForm:       report.StoreSystem,
			NotAssessed:     `http.sslVerify is false in C:\Users\jdoe\.gitconfig, git's global configuration`,
			SelectedBy:      []string{"PATH"},
			VerificationOff: off,
		},
	}
	if broken := finding.Breach(); broken != "" {
		t.Fatalf("the fixture is not a valid finding: %s", broken)
	}
	r := everyStatusReport()
	for i := range r.Layers {
		if r.Layers[i].ID == layer.TrustMatrix {
			r.Layers[i].Findings = []report.Finding{finding, bodyFixtures[report.FindingTrustStore]}
		}
	}

	document, err := Encode(r)
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}
	if err := ValidateDocument(document); err != nil {
		t.Errorf("a document with a program that checks nothing does not match its own schema: %v", err)
	}
	text := string(document)
	for _, want := range []string{
		`"verification_off": {`, `"setting": "http.sslVerify"`, `"file": "C:\\Users\\jdoe\\.gitconfig"`,
		`"verification_off": null`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the document does not carry %s", want)
		}
	}
	spoiled := strings.Replace(text, `"setting": "http.sslVerify"`, `"setting": 7`, 1)
	if ValidateDocument([]byte(spoiled)) == nil {
		t.Error("the validator accepted a setting that is not text")
	}

	read := readBack(t, document)
	var back *report.VerificationOff
	for _, l := range read.Layers {
		for _, f := range l.Findings {
			if f.TrustStore != nil && f.TrustStore.VerificationOff != nil {
				back = f.TrustStore.VerificationOff
			}
		}
	}
	if !reflect.DeepEqual(back, off) {
		t.Errorf("read back %+v, want %+v", back, off)
	}

	var page strings.Builder
	if err := (Terminal{}).Render(&page, r); err != nil {
		t.Fatalf("terminal: %v", err)
	}
	if !strings.Contains(page.String(), "checks no certificate") {
		t.Errorf("the terminal does not carry the row's answer:\n%s", page.String())
	}
}
