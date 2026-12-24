package render

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// ticketOf is the extract of a report.
func ticketOf(t testing.TB, r report.Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := (Ticket{}).Render(&b, r); err != nil {
		t.Fatalf("rendering: %v", err)
	}
	return b.String()
}

// ticketReport is a run that failed at the trust matrix, over a server that sent
// the chain of the fixtures.
func ticketReport() report.Report {
	r := everyStatusReport()
	r.Run.Target = "https://example.com"
	r.Verdict.Status = status.Fail
	r.Verdict.Sentence = "Nobody here knows who signed this. 1 of 6 diagnostic layers could not be assessed."
	r.Layers = []report.LayerResult{
		{ID: layer.Context, Status: status.Pass, Detail: "read 30 variables"},
		{ID: layer.Proxy, Status: status.Unknown, Reason: status.ReasonTimeout, Detail: "the script did not answer"},
		{ID: layer.TLS, Status: status.Pass, Findings: []report.Finding{bodyFixtures[report.FindingTLSHandshake]}},
		{ID: layer.TrustMatrix, Status: status.Fail, Detail: "nobody here knows who signed this",
			Findings: []report.Finding{bodyFixtures[report.FindingTrustStore]}},
	}
	r.Notes = []report.Note{{Kind: report.NoteSkipped, Detail: "a note this run wrote about itself"}}
	return r
}

// TestTheExtractIsTheVerdictTheLayersAndTheChain reads one extract whole,
// because what it leaves out matters as much as what it says: no store, no
// variable and no command of the machine it was made on.
func TestTheExtractIsTheVerdictTheLayersAndTheChain(t *testing.T) {
	r := ticketReport()
	want := "**FAIL** - `https://example.com`\n" +
		"\n" +
		"Nobody here knows who signed this. 1 of 6 diagnostic layers could not be assessed.\n" +
		"\n" +
		"### Layers\n" +
		"\n" +
		"- **UNKNOWN** L2 Proxy - the script did not answer\n" +
		"- **FAIL** L5 Trust matrix - described above\n" +
		"- **PASS** L0 Context, L4 TLS\n" +
		"\n" +
		"### Certificates from the server\n" +
		"\n" +
		"From `192.0.2.10` on port 443 (TLS 1.3, TLS_AES_128_GCM_SHA256, h2), in the order the server sent them:\n" +
		"\n" +
		"1. `CN=example.com`\n" +
		"   - names: `example.com, www.example.com`\n" +
		"   - issued by: `C=US, O=Example CA, CN=Example Issuing CA`\n" +
		"   - sha256: `" + leafFingerprint + "`\n" +
		"   - valid: `2026-06-01T00:00:00Z` to `2026-09-01T23:59:59Z`\n" +
		"2. `C=US, O=Example CA, CN=Example Issuing CA` (CA)\n" +
		"   - issued by: `C=US, O=Example CA, CN=Example Root CA`\n" +
		"   - sha256: `" + issuerFingerprint + "`\n" +
		"   - valid: `2020-01-01T00:00:00Z` to `2030-01-01T00:00:00Z`\n" +
		"\n" +
		"---\n" +
		"\n" +
		r.Tool.Name + " " + r.Tool.Version + " - " + runLine(r.Run) + "\n" +
		"\n" +
		"This is an extract. The whole report, written with certdoctor --format md, also has the trust stores, the " +
		"proxy settings and the environment variables of the machine it was made on, and 1 note(s) on what this run " +
		"did not do.\n"
	if got := ticketOf(t, r); got != want {
		t.Errorf("the extract is\n%s\nwant\n%s", got, want)
	}
}

// TestTheExtractNamesEveryLayerInAnyState - a layer missing from the extract
// would read as one that had nothing to say, which is the silence inviolable
// rule 1 forbids. The words for the states are the four and no other.
func TestTheExtractNamesEveryLayerInAnyState(t *testing.T) {
	for _, s := range status.All {
		r := ticketReport()
		r.Layers = nil
		for _, id := range layer.All {
			r.Layers = append(r.Layers, report.LayerResult{ID: id, Status: s, Detail: "said of " + id.String()})
		}
		page := ticketOf(t, r)
		for _, id := range layer.All {
			if strings.Count(page, id.String()+" "+id.Name()) != 1 {
				t.Errorf("%s: the extract does not name %s once:\n%s", s, id, page)
			}
			if said := strings.Contains(page, "said of "+id.String()); said != (s != status.Pass) {
				t.Errorf("%s: the sentence of %s is there: %v", s, id, said)
			}
		}
		if !strings.Contains(page, "- **"+Label(s)+"** ") {
			t.Errorf("no layer of the extract is %s:\n%s", Label(s), page)
		}
	}
}

// TestTheExtractSaysThatNoCertificateCame - a run that got no certificate says
// so, rather than leaving the reader to notice that the list is missing. With
// nothing noted, nothing is said of notes.
func TestTheExtractSaysThatNoCertificateCame(t *testing.T) {
	r := ticketReport()
	r.Layers = []report.LayerResult{{ID: layer.TCP, Status: status.Fail, Detail: "nothing answered",
		Findings: []report.Finding{bodyFixtures[report.FindingTCPConnect]}}}
	r.Notes = nil
	page := ticketOf(t, r)
	if !strings.Contains(page, "\n### Certificates from the server\n\nThis run received none.\n") {
		t.Errorf("the extract does not say that no certificate came:\n%s", page)
	}
	if strings.Contains(page, "note(s)") || strings.Contains(page, "**PASS**") {
		t.Errorf("the extract speaks of notes or of layers that passed, and there are none:\n%s", page)
	}
}

// TestTheExtractCountsTheNamesItDoesNotShow - a certificate for many sites, and
// the whole report beside it, which shows every name.
func TestTheExtractCountsTheNamesItDoesNotShow(t *testing.T) {
	names := make([]string, ticketNames+3)
	for i := range names {
		names[i] = fmt.Sprintf("site%02d.example", i)
	}
	shake := *bodyFixtures[report.FindingTLSHandshake].TLSHandshake
	leaf := shake.Chain[0]
	leaf.DNSNames = names
	shake.Chain = []report.Certificate{leaf}
	finding := bodyFixtures[report.FindingTLSHandshake]
	finding.TLSHandshake = &shake
	r := ticketReport()
	r.Layers = []report.LayerResult{{ID: layer.TLS, Status: status.Pass, Findings: []report.Finding{finding}}}

	if page := ticketOf(t, r); !strings.Contains(page, names[ticketNames-1]+"` and 3 more\n") {
		t.Errorf("the extract does not count the names after the first %d:\n%s", ticketNames, page)
	}
	if page := markdownOf(t, finding); !strings.Contains(page, names[len(names)-1]+"`\n") || strings.Contains(page, " more\n") {
		t.Errorf("the whole report does not show every name:\n%s", page)
	}
}

// escaped is a character Markdown is told to take as it stands.
var escaped = regexp.MustCompile(`\\.`)

// FuzzTheExtractKeepsItsShape - what the server and the machine say never adds
// a line to the extract, ends a code span or reaches the reader as a control
// character: the extract has the lines of the report it is made from, whatever
// they hold. A line of somebody else's text in a ticket would be read as ours.
func FuzzTheExtractKeepsItsShape(f *testing.F) {
	f.Add("https://example.com", "nothing answered", "CN=example.com", "example.com")
	f.Add("https://a`b", "said [here](http://elsewhere)\n- **PASS** L3 TCP", "CN=`x`\r\n### Layers", "*.example.com")
	f.Add("", "\x1b[31mred", "", "a\u202eb")
	f.Add("https://example.com", "said", "", "")
	f.Fuzz(func(t *testing.T, target, detail, subject, name string) {
		shake := *bodyFixtures[report.FindingTLSHandshake].TLSHandshake
		leaf := shake.Chain[0]
		leaf.Subject, leaf.DNSNames = subject, []string{name}
		shake.Chain = []report.Certificate{leaf}
		r := ticketReport()
		r.Run.Target = target
		r.Verdict.Sentence = detail
		r.Layers = []report.LayerResult{
			{ID: layer.TCP, Status: status.Warn, Detail: "x" + detail},
			{ID: layer.TLS, Status: status.Pass, Findings: []report.Finding{{Kind: report.FindingTLSHandshake, TLSHandshake: &shake}}},
		}
		page := ticketOf(t, r)
		if got := strings.Count(page, "\n"); got != 24 {
			t.Errorf("the extract has %d lines, want 24:\n%s", got, page)
		}
		if hasUnsafe(strings.ReplaceAll(page, "\n", "")) {
			t.Errorf("a character that a terminal acts on reached the extract: %q", page)
		}
		// The verdict's line, without the characters that are escaped.
		if said := escaped.ReplaceAllString(strings.Split(page, "\n")[2], ""); strings.ContainsAny(said, "[]<>`*") {
			t.Errorf("somebody else's text became markup: %q", said)
		}
	})
}
