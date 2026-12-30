package document

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The three reports in testdata were written by certdoctor 0.1.0 with --json
// on 2026-11-09 (schema 2.4), against example.com and two hosts of badssl.com,
// and kept with the parts that named the machine they ran on replaced: the
// account in profile paths and the address of the local resolver. Their
// schema_version reads 2.9: 2.5 added one value to pac_script.outcome (ADR150),
// 2.6 let a row that did not complete carry what a server sent before it
// refused a client without a certificate (ADR161), 2.7 added two namers of a
// script found by automatic discovery (D29), 2.8 added verification_off to a
// trust store row (ADR169), and 2.9 added the program_route finding (ADR191).
// None of them has a PAC script, such a refusal, a program with its check off or
// a program's row, so nothing else in them changed - their L2 still says
// discovery was not performed, which a run without the asking says today.

// TestTheWindowReadsTheReportsItIsDrawnFrom reads each of them and checks the
// facts the screens are built from.
func TestTheWindowReadsTheReportsItIsDrawnFrom(t *testing.T) {
	for _, c := range []struct {
		file, target   string
		layerStatus    []Status
		decisive       string
		yes, no, fixes int
	}{
		{"example-com.json", "https://example.com", []Status{Pass, Pass, Unknown, Pass, Pass, Fail}, "L5", 12, 1, 1},
		{"untrusted-root.json", "https://untrusted-root.badssl.com", []Status{Pass, Pass, Unknown, Pass, Pass, Fail}, "L5", 0, 16, 13},
		{"wrong-host.json", "https://wrong.host.badssl.com", []Status{Pass, Pass, Unknown, Pass, Fail, Pass}, "L4", 17, 0, 0},
	} {
		r := read(t, c.file)
		if r.Target != c.target || r.Version != "0.1.0" || r.OS != "windows" || r.Schema != SchemaVersion {
			t.Errorf("%s: target %q, version %q, system %q, schema %q", c.file, r.Target, r.Version, r.OS, r.Schema)
		}
		if r.Verdict.Status != Fail || r.Verdict.ExitCode != 4 || r.Verdict.Sentence == "" || r.Verdict.Layer != c.decisive {
			t.Errorf("%s: verdict %+v, want it about %s", c.file, r.Verdict, c.decisive)
		}
		if len(r.Layers) != len(c.layerStatus) {
			t.Fatalf("%s: %d layers, want %d", c.file, len(r.Layers), len(c.layerStatus))
		}
		for i, want := range c.layerStatus {
			if l := r.Layers[i]; l.Status != want || l.Name == "" || l.Detail == "" {
				t.Errorf("%s: layer %s is %s with name %q, want %s", c.file, l.ID, l.Status, l.Name, want)
			}
		}
		if got := r.Layers[2].Reason; got != "undetermined" {
			t.Errorf("%s: L2 gives the reason %q", c.file, got)
		}
		yes, no, fixes := 0, 0, 0
		for _, s := range r.Layers[5].Stores {
			switch s.Trust {
			case TrustYes:
				yes++
			case TrustNo:
				no++
			case TrustNotAssessed, TrustUnchecked:
				// counted by neither
			}
			if s.Command != "" {
				fixes++
			}
		}
		if yes != c.yes || no != c.no || fixes != c.fixes {
			t.Errorf("%s: %d stores trust, %d do not, %d carry a command - want %d, %d, %d", c.file, yes, no, fixes, c.yes, c.no, c.fixes)
		}
		// A finding that carries a trust store is a row of the matrix and not
		// also a finding, so the one finding of L5 left is the one that names
		// who signed the certificate.
		if n := len(r.Layers[5].Findings); n != 1 {
			t.Errorf("%s: L5 keeps %d findings besides its stores, want 1", c.file, n)
		}
	}
}

// TestAStoreKeepsAllThreeAnswers holds the answer of a store to three states:
// a store that was not assessed is not a store that said no.
func TestAStoreKeepsAllThreeAnswers(t *testing.T) {
	r, err := Decode([]byte(`{"layers":[{"id":"L5","findings":[
		{"kind":"trust_store","trust_store":{"runtime":"a","trusts_presented_chain":true}},
		{"kind":"trust_store","trust_store":{"runtime":"b","trusts_presented_chain":false}},
		{"kind":"trust_store","trust_store":{"runtime":"c","trusts_presented_chain":null}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	stores := r.Layers[0].Stores
	if len(stores) != 3 || stores[0].Trust != TrustYes || stores[1].Trust != TrustNo || stores[2].Trust != TrustNotAssessed {
		t.Fatalf("read %+v", stores)
	}
}

// TestAProgramThatChecksNothingIsItsOwnAnswer reads verification_off (ADR169):
// beside a null answer it is a program that checks no certificate, and a null
// verification_off leaves a row without an answer what it was.
func TestAProgramThatChecksNothingIsItsOwnAnswer(t *testing.T) {
	r, err := Decode([]byte(`{"layers":[{"id":"L5","findings":[
		{"kind":"trust_store","trust_store":{"runtime":"git","trusts_presented_chain":null,
			"verification_off":{"setting":"GIT_SSL_NO_VERIFY","file":""}}},
		{"kind":"trust_store","trust_store":{"runtime":"curl","trusts_presented_chain":null,"verification_off":null}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	stores := r.Layers[0].Stores
	if len(stores) != 2 || stores[0].Trust != TrustUnchecked || stores[1].Trust != TrustNotAssessed {
		t.Fatalf("read %+v", stores)
	}
}

// TestAFixCarriesWhatTheCommandNeeds reads every part of a command the matrix
// shows beside it.
func TestAFixCarriesWhatTheCommandNeeds(t *testing.T) {
	r, err := Decode([]byte(`{"layers":[{"id":"L5","reason":null,"findings":[
		{"kind":"trust_store","trust_store":{"runtime":"java","instance":"x","trust_anchor_count":7,
		"selected_by":["JAVA_HOME"],"fix":{"command":"keytool","requires_elevation":true,
		"elevation":"administrator","caveat":"in cmd.exe"}}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := r.Layers[0].Stores[0]
	if s.Command != "keytool" || !s.NeedsAdmin || s.Elevation != "administrator" || s.Caveat != "in cmd.exe" ||
		s.Anchors != 7 || len(s.ChosenBy) != 1 || r.Layers[0].Reason != "" {
		t.Fatalf("read %+v", s)
	}
}

// TestTheCertificateIsOfferedOnlyWhenACommandWaitsForItAndAStoreHasIt -
// ADR166 point 4: Save the authority's certificate stands when a command
// still needs the file and a store here trusts the chain, and not when either
// is missing - nor for a command waiting for something else.
func TestTheCertificateIsOfferedOnlyWhenACommandWaitsForItAndAStoreHasIt(t *testing.T) {
	store := func(trusts, placeholder string) string {
		fix := `null`
		if placeholder != "" {
			fix = `{"command":"certutil -addstore Root \"` + placeholder + `\"","placeholders":["` + placeholder + `"]}`
		}
		return `{"kind":"trust_store","trust_store":{"runtime":"x","trusts_presented_chain":` + trusts + `,"fix":` + fix + `}}`
	}
	for _, c := range []struct {
		name   string
		stores []string
		want   bool
	}{
		{"a command waits and another store trusts", []string{store("false", certificatePlaceholder), store("true", "")}, true},
		{"no store trusts", []string{store("false", certificatePlaceholder), store("null", "")}, false},
		{"no command waits for the file", []string{store("false", "<alias>"), store("true", "")}, false},
		{"no command at all", []string{store("false", ""), store("true", "")}, false},
	} {
		r, err := Decode([]byte(`{"layers":[{"id":"L5","findings":[` + strings.Join(c.stores, ",") + `]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.AuthorityToSave(); got != c.want {
			t.Errorf("%s: offered %v, want %v", c.name, got, c.want)
		}
	}
	if s := read(t, "example-com.json").Layers[5].Stores; !slices.ContainsFunc(s, func(s Store) bool {
		return slices.Equal(s.Placeholders, []string{certificatePlaceholder})
	}) {
		t.Error("the example's command that waits for the certificate was read without its placeholder")
	}
}

// TestWhyNoCertificateWasSavedIsTheTrustLayersOwnNote - the reason is the
// trust layer's note that opens with the mark, without the mark; a note of
// another layer, of no layer, or of L5 about something else is not it.
func TestWhyNoCertificateWasSavedIsTheTrustLayersOwnNote(t *testing.T) {
	for _, c := range []struct {
		name, notes, want string
	}{
		{"the trust layer's note", `[{"layer":"L5","detail":"` + unsavedPrefix + `no store here trusts the chain"}]`,
			"no store here trusts the chain"},
		{"another layer's", `[{"layer":"L4","detail":"` + unsavedPrefix + `x"}]`, ""},
		{"no layer's", `[{"layer":null,"detail":"` + unsavedPrefix + `x"}]`, ""},
		{"L5 about something else", `[{"layer":"L5","detail":"the matrix asks only some runtimes"}]`, ""},
		{"no notes", `null`, ""},
	} {
		r, err := Decode([]byte(`{"notes":` + c.notes + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if r.Unsaved != c.want {
			t.Errorf("%s: read %q, want %q", c.name, r.Unsaved, c.want)
		}
	}
}

// TestARunsWordsAboutItselfAreRead - its notes, when it began and whether it
// masked host names, which the server for AI assistants hands on.
func TestARunsWordsAboutItselfAreRead(t *testing.T) {
	r, err := Decode([]byte(`{"run": {"started_at": "2026-12-29T18:39:37Z", "redacted": true},
		"notes": [{"layer": null, "detail": "about the run"}, {"layer": "L4", "detail": "about a layer"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Note{{Says: "about the run"}, {Layer: "L4", Says: "about a layer"}}
	if !slices.Equal(r.Notes, want) || r.StartedAt != "2026-12-29T18:39:37Z" || !r.Redacted {
		t.Errorf("read as %+v, began %q, masked %v", r.Notes, r.StartedAt, r.Redacted)
	}
}

// TestAVerdictAboutNoLayerIsReadAsNone - null is the sentence naming no layer
// (ADR123), and a document from before the field has none either.
func TestAVerdictAboutNoLayerIsReadAsNone(t *testing.T) {
	for _, b := range []string{`{"verdict":{"layer":null}}`, `{"verdict":{}}`} {
		r, err := Decode([]byte(b))
		if err != nil || r.Verdict.Layer != "" {
			t.Errorf("%s was read as a verdict about %q (%v)", b, r.Verdict.Layer, err)
		}
	}
}

// TestTheHeadIsReadOnItsOwn - the schema and the version are read from a
// document whose other fields this window could not read, so another schema
// is told apart from no document at all.
func TestTheHeadIsReadOnItsOwn(t *testing.T) {
	h, err := ReadHead([]byte(`{"schema_version":"3.0","tool":{"version":"0.2.0"},"verdict":{"exit_code":"four"}}`))
	if err != nil || h.Schema != "3.0" || h.Version != "0.2.0" {
		t.Errorf("read %+v (%v)", h, err)
	}
	if _, err := Decode([]byte(`{"schema_version":"3.0","verdict":{"exit_code":"four"}}`)); err == nil {
		t.Error("a document the whole read cannot take was read - the head is what tells it apart")
	}
	if _, err := ReadHead([]byte("certdoctor: not a URL")); err == nil {
		t.Error("words were read as a head")
	}
}

// TestADocumentThatIsNotJSONIsRefused is the one judgement this reader makes.
func TestADocumentThatIsNotJSONIsRefused(t *testing.T) {
	for _, b := range []string{"", "certdoctor: not a URL", `{"layers":`} {
		if _, err := Decode([]byte(b)); err == nil {
			t.Errorf("%q was read as a report", b)
		}
	}
}

// TestTheStatusesAreTheReportsOwn - the four values are the vocabulary's, not
// a copy of it.
func TestTheStatusesAreTheReportsOwn(t *testing.T) {
	for _, s := range []Status{Pass, Warn, Fail, Unknown} {
		if !s.Valid() {
			t.Errorf("%q is not a status of the report", s)
		}
	}
}

func read(t *testing.T, name string) Report {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Decode(b)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}
