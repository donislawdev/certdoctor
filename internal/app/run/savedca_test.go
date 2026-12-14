package run

import (
	"context"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// --save-ca through the orchestrator - ADR166. The trust layer says why it
// saved nothing in a note of its own, and the keytool alias it names is made
// from the authority's common name, which --redact must not let through.

func TestALayersOwnNoteCarriesTheLayerItCameFrom(t *testing.T) {
	said := trust.UnsavedPrefix + "no store on this machine was found to trust this chain"
	for _, c := range []struct {
		name   string
		note   report.Note
		breach string // empty: the note is admitted
	}{
		{"a well-formed note", report.Note{Kind: report.NoteSkipped, Detail: said}, ""},
		{"a note naming its layer itself", report.Note{Kind: report.NoteSkipped, Layer: layer.Resolution, Detail: said},
			"names a layer itself"},
		{"a kind outside the list", report.Note{Kind: "guessed", Detail: said}, "with the kind"},
		{"a note saying nothing", report.Note{Kind: report.NoteSkipped}, "and not what"},
		{"a reason outside the list", report.Note{Kind: report.NoteSkipped, Reason: "guessed", Detail: said},
			"with the reason"},
	} {
		admitted := c.breach == ""
		t.Run(c.name, func(t *testing.T) {
			o := baseOptions(newClock())
			o.Layers[layer.TrustMatrix] = func(context.Context) Answer {
				return Answer{Status: status.Pass, Detail: "1 of 1 store(s) trust the presented chain",
					Findings: []report.Finding{}, Notes: []report.Note{c.note}}
			}
			r, err := Execute(context.Background(), o)
			if err != nil {
				t.Fatalf("the walk failed: %v", err)
			}
			var found, breach bool
			for _, note := range r.Notes {
				if note.Detail == said {
					found = true
					if note.Layer != layer.TrustMatrix {
						t.Errorf("the note was stamped %q, want %q", note.Layer, layer.TrustMatrix)
					}
				}
				breach = breach || !admitted && note.Layer == layer.TrustMatrix && strings.Contains(note.Detail, c.breach)
			}
			if found != admitted || breach == admitted {
				t.Errorf("admitted %v and called a breach %v, want the note admitted %v: %+v", found, breach, admitted, r.Notes)
			}
		})
	}
}

func TestTheKeytoolAliasIsMaskedWithTheAuthorityItIsMadeFrom(t *testing.T) {
	authority := &report.Anchor{CommonName: "intranet.corp", FingerprintSHA256: "3f2a1b9c" + strings.Repeat("0", 56)}
	plain := trust.AliasOf(authority.CommonName, authority.FingerprintSHA256)
	if plain != "intranet-corp-3f2a1b9c" {
		t.Fatalf("the alias is %q, so this test no longer shows what slips past masking", plain)
	}
	for _, c := range []struct {
		name   string
		mode   redact.Mode
		masked bool
	}{
		{"under --redact", redact.Everything, true},
		{"without it", redact.Credentials, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := baseOptions(newClock())
			o.Redaction = redact.New(c.mode, redact.Host("intranet.corp"))
			no := false
			command := "keytool -importcert -alias '" + plain + "' -file '/srv/ca.pem'"
			o.Layers[layer.TrustMatrix] = func(context.Context) Answer {
				return Answer{
					Status: status.Fail,
					Detail: "0 of 1 store(s) trust the presented chain",
					Findings: []report.Finding{{
						Kind:    report.FindingTrustStore,
						Summary: "OpenJDK 25 does NOT trust the presented chain",
						Source:  report.SourceDetected,
						TrustStore: &report.TrustStore{
							Runtime:              "java",
							Instance:             "/srv/jdk-25",
							Variant:              "jdk",
							Architecture:         "x64",
							StorePath:            "/srv/jdk-25/lib/security/cacerts",
							StoreForm:            report.StoreFile,
							TrustAnchorCount:     158,
							TrustsPresentedChain: &no,
							TrustFailure:         report.UnknownAuthority,
							SelectedBy:           []string{},
							Fix:                  &report.Fix{Command: command, Placeholders: []string{}, AliasFrom: authority},
						},
					}},
				}
			}
			r, err := Execute(context.Background(), o)
			if err != nil {
				t.Fatalf("the walk failed: %v", err)
			}
			row := rowFor(t, r, layer.TrustMatrix)
			if noteNames(r.Notes, layer.TrustMatrix) || len(row.Findings) != 1 || row.Findings[0].TrustStore.Fix == nil {
				t.Fatalf("the layer was degraded or lost its command: %+v", r.Notes)
			}
			got := row.Findings[0].TrustStore.Fix.Command
			if strings.Contains(got, "intranet") != !c.masked {
				t.Errorf("the command reads %q", got)
			}
			if c.masked && !strings.Contains(got, "-3f2a1b9c'") {
				t.Errorf("the fingerprint half of the alias is gone, so two authorities could share a masked name: %q", got)
			}
		})
	}
}
