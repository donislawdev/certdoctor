package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Ticket renders an extract of a report, for somebody to paste into a ticket or
// an e-mail: the verdict, every layer that did not pass with its sentence, and
// the certificates the server sent - ADR189, decided by the owner.
//
// IT IS THE ONE FORMAT THAT LEAVES FINDINGS OUT, AND IT SAYS SO ITSELF. The
// reader is whoever runs the server or the help desk, and most of a whole report
// is about the machine it was made on: its trust stores, its proxy settings, its
// variables. Inviolable rule 1 is kept by the last paragraph, which names what
// is not there and the format that has it - so an extract cannot be read as the
// whole. That is also why it is not among the surfaces of the parity test, which
// holds the four formats that carry everything.
//
// NO LAYER IS LEFT OUT, only what stands under one. A layer that passed is a
// name on one line and any other is its status and its sentence, so what could
// not be assessed is in the extract as plainly as what failed.
//
// THE CLOSING LINE OF THE OTHER PAGES IS NOT HERE. It tells the person holding
// the report to read it before pasting it, and here it would be pasted along and
// read by somebody it says nothing to. The extract is short enough to be read
// whole before it is sent, and --redact masks the host names in it as it does in
// any format.
type Ticket struct{}

// ticketNames is how many of a certificate's names the extract shows. A
// certificate shared by many sites can carry more than a hundred, and the rest
// are counted.
const ticketNames = 10

// Render writes the whole extract, or nothing, for the reason Terminal.Render
// gives.
func (t Ticket) Render(w io.Writer, r report.Report) error {
	var b strings.Builder

	fmt.Fprintf(&b, "**%s** - %s\n\n%s\n",
		mdText(Label(r.Verdict.Status)), mdCode(r.Run.Target), mdText(r.Verdict.Sentence))
	t.writeLayers(&b, r)
	t.writeChain(&b, r.Layers)
	t.writeExtent(&b, r)

	_, err := io.WriteString(w, b.String())
	return err
}

// writeLayers prints the layers that did not pass, in the report's order, and
// then the ones that did on a line of their own.
//
// The sentence is there for every status but PASS (status.RequiresDetail), so
// the reason a program branches on is left to the formats that carry it. A
// sentence the verdict has just said word for word is not said twice.
func (t Ticket) writeLayers(b *strings.Builder, r report.Report) {
	b.WriteString("\n### Layers\n\n")
	var passed []string
	for _, row := range r.Layers {
		name := mdText(row.ID.String() + " " + row.ID.Name())
		if row.Status == status.Pass {
			passed = append(passed, name)
			continue
		}
		said := mdText(row.Detail)
		if repeated(r.Verdict.Sentence, row.Detail) {
			said = "described above"
		}
		fmt.Fprintf(b, "- **%s** %s - %s\n", mdText(Label(row.Status)), name, said)
	}
	if len(passed) > 0 {
		fmt.Fprintf(b, "- **%s** %s\n", mdText(Label(status.Pass)), strings.Join(passed, ", "))
	}
}

// repeated is whether the verdict's sentence holds a layer's own whole. The
// first letter is not compared, because the verdict begins with it in capitals
// when it begins with the layer's words.
func repeated(verdict, detail string) bool {
	return len(detail) > 1 && strings.Contains(verdict, detail[1:])
}

// writeChain prints the certificates the server sent, or that none came.
//
// THE CHAIN STANDS ON ONE ROW OF THE REPORT, the first address that presented
// one (TLSHandshake), so the address is named: another address may have
// presented another chain, and the TLS layer's sentence above says when one did.
func (t Ticket) writeChain(b *strings.Builder, layers []report.LayerResult) {
	b.WriteString("\n### Certificates from the server\n\n")
	shake := presented(layers)
	if shake == nil {
		b.WriteString("This run received none.\n")
		return
	}
	fmt.Fprintf(b, "From %s on port %d (%s), in the order the server sent them:\n\n",
		mdCode(shake.Address), shake.Port, mdText(handshakeValue(*shake)))
	for i, certificate := range shake.Chain {
		// The subject in a code span and not escaped as text: a wildcard name is
		// common here, and a ticket that shows Markdown as it is typed would show
		// the backslash as part of the name.
		subject := mdCode(subjectLine(certificate))
		if certificate.IsCA {
			subject += " (CA)"
		}
		fmt.Fprintf(b, "%d. %s\n", i+1, subject)
		writeCertificate(b, "   ", certificate, ticketNames)
	}
}

// presented is the handshake that carries the chain, or nil when no
// certificate arrived.
func presented(layers []report.LayerResult) *report.TLSHandshake {
	for _, row := range layers {
		for _, finding := range row.Findings {
			if finding.TLSHandshake != nil && len(finding.TLSHandshake.Chain) > 0 {
				return finding.TLSHandshake
			}
		}
	}
	return nil
}

// writeExtent says when, where and by what the report was made, and what of it
// is not here.
func (t Ticket) writeExtent(b *strings.Builder, r report.Report) {
	fmt.Fprintf(b, "\n---\n\n%s %s - %s\n", mdText(r.Tool.Name), mdText(r.Tool.Version), mdText(runLine(r.Run)))
	notes := ""
	if n := len(notesForPeople(r.Notes)); n > 0 {
		notes = fmt.Sprintf(", and %d note(s) on what this run did not do", n)
	}
	fmt.Fprintf(b, "\nThis is an extract. The whole report, written with certdoctor --format md, also has the trust "+
		"stores, the proxy settings and the environment variables of the machine it was made on%s.\n", notes)
}
