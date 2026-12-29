package render

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Terminal renders a report for a person at a console.
//
// It takes its colour and glyph modes as fields rather than working them out,
// because deciding them means asking the operating system and this type is
// meant to be renderable into a buffer in a test. The zero value is the safe
// one: no colour and plain ASCII markers, which are readable in every terminal,
// every log file and every ticket.
type Terminal struct {
	Color ColorMode
	Glyph GlyphMode
}

// footer is the sentence the report ends with, every time.
//
// It is not boilerplate. The report carries internal host names and file system
// paths because that is what makes it useful in a ticket, and the person about
// to paste it is the only one who can decide whether that is all right. Masking
// is a filter and not a guarantee, and saying so is the difference between a
// tool that leaked something and a tool that warned you first.
const footer = "This report contains internal names and paths. Read it before pasting it anywhere."

// Render writes the whole report, or nothing.
//
// It assembles into a buffer and writes once. A renderer that streamed would
// leave half a report on standard output when it failed halfway, and half a
// report looks exactly like a whole one to whatever reads it next.
func (t Terminal) Render(w io.Writer, r report.Report) error {
	var b strings.Builder

	t.writeHeading(&b, r)
	t.writeVerdict(&b, r)
	t.writeLayers(&b, r)
	t.writeNotes(&b, r)
	fmt.Fprintf(&b, "\n%s\n", footer)

	_, err := io.WriteString(w, b.String())
	return err
}

// writeHeading prints the line that says which build looked at what, when.
//
// THE TIMESTAMP IS DELIBERATELY COARSER HERE THAN IN THE MACHINE READABLE
// REPORT, and the difference is a decision rather than an oversight. The
// document carries nanoseconds so that two runs inside one second can be put in
// order by whatever reads them. A person reading a heading cannot use them and
// has to read past them, so this stops at the second. Both are UTC, and that
// part is not a preference - a report is written on one machine and read on
// another.
func (t Terminal) writeHeading(b *strings.Builder, r report.Report) {
	fmt.Fprintf(b, "%s %s   %s\n", visible(r.Tool.Name), visible(r.Tool.Version), visible(r.Run.Target))
	fmt.Fprintf(b, "%s   %s   privilege: %s   took %s\n",
		r.Run.StartedAt.UTC().Format(time.RFC3339),
		visible(r.Run.Platform.OS+"/"+r.Run.Platform.Arch),
		visible(string(r.Run.PrivilegeLevel)),
		r.Run.Duration.Round(time.Millisecond))
}

// writeVerdict prints the sentence the whole report exists for, and the exit
// code under it.
//
// EVERY LINE OF A WRAPPED SENTENCE IS PAINTED ON ITS OWN. A colour that opens on
// one line and closes on the next is a colour some pagers and log viewers drop
// at the line break, and the second half of the verdict would then lose the
// status it belongs to.
func (t Terminal) writeVerdict(b *strings.Builder, r report.Report) {
	indent := widthOf(Of(r.Verdict.Status).Marker(t.Glyph)) + 1
	b.WriteString("\n")
	for i, line := range lines(prose(visible(r.Verdict.Sentence)), pageWidth-indent, pageWidth-indent) {
		lead := strings.Repeat(" ", indent)
		if i == 0 {
			lead = t.badge(r.Verdict.Status) + " "
		}
		writeTrimmed(b, lead+Paint(r.Verdict.Status, t.Color, line))
	}
	fmt.Fprintf(b, "exit %d %s\n", r.Verdict.ExitCode.Int(), r.Verdict.ExitCode.Name())
}

// writeLayers prints one row per layer, in the order the report carries them.
//
// Column widths are measured rather than chosen. A width picked by hand looks
// right on the author's machine and truncates the first path longer than the
// one they happened to test with, and paths are the part of this report nobody
// can guess the length of.
//
// THE DETAIL WRAPS UNDER ITSELF. A continuation that went back to the left edge
// would sit in the status column, where the eye looks for the next layer.
//
// A BLANK LINE STANDS BETWEEN TWO LAYERS - ADR160, decided by the owner
// 2026-12-02. A layer's findings run on for dozens of lines, and without it the
// next layer's row read as one more of them. The other two pages for people
// part the layers by their headings.
func (t Terminal) writeLayers(b *strings.Builder, r report.Report) {
	b.WriteString("\nLAYERS\n")

	idWidth, labelWidth, nameWidth := 0, 0, 0
	for _, row := range r.Layers {
		idWidth = max(idWidth, widthOf(row.ID.String()))
		labelWidth = max(labelWidth, widthOf(Label(row.Status)))
		nameWidth = max(nameWidth, widthOf(row.ID.Name()))
	}

	for i, row := range r.Layers {
		if i > 0 {
			b.WriteString("\n")
		}
		lead := fmt.Sprintf("  %s %s  %s  %s",
			t.badge(row.Status),
			Paint(row.Status, t.Color, pad(Label(row.Status), labelWidth)),
			pad(row.ID.String(), idWidth),
			pad(row.ID.Name(), nameWidth))
		leadWidth := 2 + widthOf(Of(row.Status).Marker(t.Glyph)) + 1 + labelWidth + 2 + idWidth + 2 + nameWidth

		var pieces []piece
		if row.Reason != "" {
			pieces = append(pieces, piece{text: visible(string(row.Reason)), gap: 2})
		}
		if detail := prose(visible(row.Detail)); len(detail) > 0 {
			detail[0].gap += 2
			pieces = append(pieces, detail...)
		}
		writeFlow(b, lead, leadWidth, leadWidth+2, pieces)
		t.writeFindings(b, row)
	}
}

// writeTrimmed ends one assembled line, without the padding that ran off it.
//
// A row that stops short of the widest one would otherwise carry its padding out
// to the line end. Trailing spaces are invisible until the report is pasted
// somewhere that shows them, and then they look like the tool is careless about
// everything else too.
//
// IT IS ONE FUNCTION BECAUSE THE RULE IS ONE RULE. Two column blocks now end
// their lines - the layer rows and the findings beneath them - and writing the
// same trim twice would mean one of them could lose it while the other kept it.
// It also gave the mutation register two places matching one anchor, which is
// reported as a skip: a mutation that proves nothing, in the quietest way this
// register can fail.
func writeTrimmed(b *strings.Builder, line string) {
	b.WriteString(strings.TrimRight(line, " "))
	b.WriteString("\n")
}

// writeFindings prints what one layer established, underneath its own row.
//
// THREE STATES AND ALL THREE ARE VISIBLE HERE. A layer that never looked prints
// nothing - it has already said so in its row and in the notes, and a line
// saying "nothing" would read as a result. A layer that looked and found nothing
// says exactly that, because an absent section reads as a question nobody asked.
// A layer that found something prints one line per finding, except that the
// variables nobody set share one paragraph - writeNotSet.
//
// The columns are measured within the layer rather than across the report. Two
// layers' findings have nothing to do with each other, and one long path from
// the trust matrix would otherwise set the width for every environment variable
// in L0.
func (t Terminal) writeFindings(b *strings.Builder, row report.LayerResult) {
	if row.Findings == nil {
		return
	}
	if len(row.Findings) == 0 {
		b.WriteString("      nothing was found\n")
		return
	}

	// THE COLUMNS ARE MEASURED ON THE ROWS THAT STAY. A variable that went into
	// the paragraph below would otherwise go on setting the width of the summary
	// column for rows it is no longer among.
	entries, notSet := rowsForPeople(row.Findings)
	columns := measureFindings(headings(entries))
	for _, e := range entries {
		if e.group != nil {
			writeStoreGroup(b, *e.group, columns)
			continue
		}
		finding := e.finding
		writeFindingRow(b, finding, columns)
		writeChain(b, finding)
		writeFix(b, finding)
		writeAuthority(b, finding)
		writeCaveats(b, finding)
		writeAsked(b, finding)
	}
	writeNotSet(b, notSet)
}

// writeNotSet prints the variables nobody set as one paragraph of names, under
// the rows that say something more - ADR137.
//
// THE SOURCE IS IN THE LABEL. Every name in the list is known the same way, and
// one word after the last name would read as belonging to that name alone.
//
// A NAME IS DATA, so the list breaks between names and never inside one, with
// every continuation lined up after the label - the way the blocks under a
// finding already break.
func writeNotSet(b *strings.Builder, names []string) {
	if len(names) == 0 {
		return
	}
	lead := findingIndent + notSetLabel + " (" + report.SourceDefault.String() + "): "
	writeFlow(b, lead, widthOf(lead), widthOf(lead), items(visibleAll(names)))
}

// findingIndent is where a finding's row starts, under its layer.
const findingIndent = "      "

// findingColumns is how wide the summary and source columns of one layer are,
// and whether the layer is laid out as a table at all.
type findingColumns struct {
	table   bool
	summary int
	source  int
}

// measureFindings decides between a table and running text for one layer.
//
// A TABLE ONLY WHEN EVERY ROW OF IT FITS ON THE PAGE - OBS165. Padding every
// summary to the longest is what makes the source and the value readable down a
// column, and it is also what turned one long sentence in the trust matrix into
// thirteen rows four hundred characters wide, most of it spaces. So the columns
// are still measured, and then the measurement is checked against the page: a
// layer that fits is a table, and a layer that does not is written as text,
// each row as long as it needs and wrapped where it has to be. Half a table -
// some rows padded and some not - would line up nothing and look like a defect.
//
// Widths are measured on the ESCAPED text, not on the raw. A value carrying
// control bytes gets longer when they become visible, and measuring before
// escaping would set every column too narrow for the row that needed it most.
func measureFindings(findings []report.Finding) findingColumns {
	columns := findingColumns{table: true}
	for _, finding := range findings {
		columns.summary = max(columns.summary, widthOf(visible(finding.Summary)))
		columns.source = max(columns.source, widthOf(visible(finding.Source.String())))
	}
	for _, finding := range findings {
		width := widthOf(findingIndent) + columns.summary + 2 + columns.source
		if value := visible(findingValue(finding)); value != "" {
			width += 2 + widthOf(value)
		}
		if width > pageWidth {
			columns.table = false
		}
	}
	return columns
}

// writeFindingRow prints one finding's own line: what it says, where that came
// from, and the value when its kind has one.
//
// AS TEXT, THE SUMMARY WRAPS AND THE VALUE DOES NOT. The summary is a sentence
// and wraps like one; a value is an address, a proxy or a variable as the
// machine holds it, and broken at a space it would be copied as something else.
// Two spaces in front of the source and the value keep them apart from the
// words, the way the columns of a table would.
//
// THE SOURCE TRAVELS WITH THE LAST WORD OF THE SUMMARY. On its own it is one
// word saying how a sentence was established, and the first prototype of this
// page, on the owner's machine, left "detected" alone on a line under nine of
// the thirteen trust rows - a line that reads as a finding of its own.
func writeFindingRow(b *strings.Builder, finding report.Finding, columns findingColumns) {
	summary := visible(finding.Summary)
	source := visible(finding.Source.String())
	value := visible(findingValue(finding))

	if columns.table {
		line := findingIndent + pad(summary, columns.summary) + "  " + pad(source, columns.source)
		if value != "" {
			line += "  " + value
		}
		writeTrimmed(b, line)
		return
	}

	pieces := prose(summary)
	if last := len(pieces) - 1; last >= 0 {
		pieces[last].text += "  " + source
	} else {
		pieces = []piece{{text: source}}
	}
	if value != "" {
		pieces = append(pieces, piece{text: value, gap: 2})
	}
	writeFlow(b, findingIndent, widthOf(findingIndent), widthOf(findingIndent)+2, pieces)
}

// writeCaveats prints what a row does not settle, under the row.
//
// IT EXISTS BECAUSE THREE BODIES CARRIED THESE AND THIS PAGE SHOWED NONE OF
// THEM. proxy_stack, pac_script and proxy_challenge each assemble a list of our
// own sentences about the limits of what they measured, every one of them
// reached the machine readable document, and a person at a terminal saw none.
// Found by running the binary: a PAC row printed an answer, the layer refused to
// rest a verdict on it because the file had spent its resolver allowance, and
// the only place saying so was the JSON. That is OBS129's shape - a field no
// surface renders is a field that does not exist - and it is worse here than
// where OBS129 found it, because these sentences are the REASON a verdict came
// out the way it did.
//
// THE PREFIX IS THE ONE ALREADY IN USE. writeAuthority and writeFix have printed
// their single caveat as "note:" since they existed, so a reader who has seen
// one of those recognises this without learning a second convention.
//
// EVERY CAVEAT IS OURS, NOT THE MACHINE'S - the three bodies say so where they
// declare the field - so nothing here is somebody else's text. It still goes
// through visible, because the rule on this page is that borrowed strings are
// escaped and deciding case by case is how one gets missed.
func writeCaveats(b *strings.Builder, finding report.Finding) {
	for _, caveat := range caveatsOf(finding) {
		writeLabelled(b, "note:", prose(visible(caveat)))
	}
}

// caveatsOf says which body on a finding carries the caveat list.
//
// IT WAS INLINE IN writeCaveats UNTIL A SECOND RENDERER NEEDED IT. Copied
// instead of extracted, it would have been one rule in two places - and this
// tree has measured what that costs six times over: the copies disagree
// silently, and the first sign of it is the mutation register reporting SKIP
// because one anchor now matches two sites. Three bodies carry caveats today and
// a fourth will be added by somebody who greps for one of these field names.
func caveatsOf(finding report.Finding) []string {
	switch {
	case finding.PACScript != nil:
		return finding.PACScript.Caveats
	case finding.ProxyStack != nil:
		return finding.ProxyStack.Caveats
	case finding.ProxyChallenge != nil:
		return finding.ProxyChallenge.Caveats
	case finding.ProgramRoute != nil:
		return finding.ProgramRoute.Caveats
	}
	return nil
}

// fixUnder is the command under a row, for the two kinds that carry one.
func fixUnder(finding report.Finding) *report.Fix {
	switch {
	case finding.TrustStore != nil:
		return finding.TrustStore.Fix
	case finding.ProgramRoute != nil:
		return finding.ProgramRoute.Fix
	}
	return nil
}

// writeAsked prints the names a PAC file sent to a resolver, underneath the row
// for that script.
//
// IT IS ON THIS PAGE AND NOT ONLY IN THE MACHINE READABLE DOCUMENT, which is the
// opposite of the decision proxyStackValue records about an exception list three
// hundred lines down - and the difference is what the two fields are FOR. An
// exception list is configuration the reader can go and look at; these names are
// evidence of something they cannot see any other way. The allowed set is a list
// of PLACES and a resolver is on it, so every query somebody else's file provokes
// is permitted by construction and no guard in this program reports it. If this
// page does not say what was asked, the person running certdoctor on their own
// machine never learns their PAC file sent names out of it.
//
// IT IS BOUNDED BY CONSTRUCTION RATHER THAN BY A LIMIT HERE. The sandbox allows
// one evaluation a fixed number of DISTINCT names, so this block cannot become
// the wall of host names that argument was about.
//
// NOTHING IS PRINTED WHEN NOTHING WAS ASKED, and that includes a script that ran
// and asked about nothing. The distinction between that and a script that never
// ran is real and is kept - it is in the document a program reads, where null and
// an empty array can say it. On a page for a person, a heading over no names
// would be a line asking to be interpreted.
//
// EVERY NAME GOES THROUGH visible: it comes out of somebody else's file, which
// makes it the last string that should reach a terminal unescaped.
func writeAsked(b *strings.Builder, finding report.Finding) {
	if finding.PACScript == nil || len(finding.PACScript.Asked) == 0 {
		return
	}
	writeTrimmed(b, fmt.Sprintf("        asked a resolver about %d name(s):", len(finding.PACScript.Asked)))
	for _, name := range finding.PACScript.Asked {
		writeTrimmed(b, fmt.Sprintf("          %s", visible(name)))
	}
}

// writeAuthority prints who signed the chain, which stores hold that signer and
// what the answer does not settle, underneath the row that carries it.
//
// IT IS THE THIRD PLACE THIS RENDERER GOES TWO LEVELS DEEP, and it earns it the
// same way the chain and the command do: this is the product rather than a
// detail of it. The row above states the measurement in one line, and the reason
// the rest is not up there with it is arithmetic - every summary in a layer is
// padded to the longest, so a paragraph in this one would push the source column
// of every trust row on the machine off the side of the window.
//
// THE CAVEAT IS PRINTED LAST AND ALWAYS. Inviolable rule 21 asks for the
// heuristic to be named as a heuristic, and a hedge shown only when the answer
// is uncomfortable teaches a reader that prose here means bad news - which is
// the accusation reintroduced by layout.
//
// EVERYTHING BORROWED GOES THROUGH visible. An issuer is text out of somebody
// else's certificate and an instance is a path off this machine, and either can
// carry an escape sequence into the terminal of the person deciding whether they
// are being watched.
func writeAuthority(b *strings.Builder, finding report.Finding) {
	if finding.SigningAuthority == nil {
		return
	}
	authority := finding.SigningAuthority
	writeLabelled(b, "evidence:", append(prose("leaf fingerprint"), piece{text: visible(authority.LeafFingerprint), gap: 1}))
	// ONE STORE IS ONE PIECE, and a list of them wraps between stores. A store is
	// a runtime and a path, and on this machine half the paths have a space in
	// them - broken there, one store would read as two.
	if len(authority.TrustingStores) > 0 {
		writeLabelled(b, "held by:", items(visibleAll(authority.TrustingStores)))
	}
	if len(authority.RefusingStores) > 0 {
		writeLabelled(b, "not held by:", items(visibleAll(authority.RefusingStores)))
	}
	// WHERE THE NAME CAME FROM, ON THE SURFACE WHERE SOMEBODY DECIDES WHETHER TO
	// BE ALARMED. The summary already says the product; this line says which part
	// of the issuer carried it, which is what a reader would go and check. The
	// product name is ours and needs no escaping, and the attribute is one of two
	// literals this program chose - but both go through visible anyway, because
	// the day one of them stops being ours is not a day anybody will remember
	// this line.
	if authority.Inspection != nil {
		writeLabelled(b, "inspection product:", prose(fmt.Sprintf("%s, named in the issuer's %s",
			visible(authority.Inspection.Product), visible(authority.Inspection.MatchedAttribute))))
	}
	writeLabelled(b, "note:", prose(visible(authority.Caveat)))
}

// visibleAll is visible applied to every entry of a list, for the places that
// wrap a list between its entries and so can no longer escape it joined.
func visibleAll(list []string) []string {
	shown := make([]string, 0, len(list))
	for _, entry := range list {
		shown = append(shown, visible(entry))
	}
	return shown
}

// writeFix prints the command that would repair one row, underneath it.
//
// IT IS THE SECOND PLACE THIS RENDERER GOES TWO LEVELS DEEP, and for the same
// reason as the chain: this is the product rather than a detail of it. A command
// squeezed into the value column would be wrapped by the terminal at whatever
// width the window happens to be, and a wrapped command is one somebody pastes
// in two pieces.
//
// THE ELEVATION LINE COMES BEFORE THE COMMAND, and that order is the whole of
// docs/20 rule 5. A warning underneath is a warning read after the command has
// been copied.
//
// EVERYTHING GOES THROUGH visible BECAUSE THE PATH IN IT IS SOMEBODY ELSE'S.
// A store path is read off this machine, and a directory named with an escape
// sequence in it would otherwise rewrite the line a person is about to run.
func writeFix(b *strings.Builder, finding report.Finding) {
	fix := fixUnder(finding)
	if fix == nil {
		return
	}
	writeRepair(b, *fix, func() {
		// THE COMMAND IS ONE PIECE, so it is the one line on this page allowed to
		// run past the page's width - and it is the line that has to. A command
		// broken over two lines is pasted as two commands.
		writeLabelled(b, "run:", []piece{{text: visible(fix.Command)}})
	})
}

// writeRepair prints everything said around a command - the elevation before
// it, the placeholders and the caveat after it - with commands writing what
// stands between: one row's command, or the stores of a group with theirs.
func writeRepair(b *strings.Builder, fix report.Fix, commands func()) {
	if fix.RequiresElevation {
		writeLabelled(b, "needs elevated rights:", prose(visible(fix.Elevation)))
	}
	commands()
	if len(fix.Placeholders) > 0 {
		// NAMED RATHER THAN COUNTED. "Two things to replace" makes somebody hunt;
		// the words themselves can be searched for in the line above.
		writeLabelled(b, "replace first:", items(visibleAll(fix.Placeholders)))
	}
	if fix.Caveat != "" {
		writeLabelled(b, "note:", prose(visible(fix.Caveat)))
	}
}

// writeStoreGroup prints the trust store rows of one runtime that say the same
// thing under one heading - ADR160 - with every store on a line of its own.
//
// THE ELEVATION STILL COMES BEFORE THE FIRST COMMAND, for the reason writeFix
// gives, so the stores and their commands stand where a single row's command
// would.
func writeStoreGroup(b *strings.Builder, g storeGroup, columns findingColumns) {
	writeFindingRow(b, g.headingFinding(), columns)
	if g.fix == nil {
		writeMembers(b, g)
		return
	}
	writeRepair(b, *g.fix, func() { writeMembers(b, g) })
}

// writeMembers prints the stores of a group, each with its command when theirs
// differ, and the one command after them when it is the same line for all.
//
// A STORE IS DATA, so its instance is one piece and its count wraps after it -
// a path broken at its space would read as two stores.
func writeMembers(b *strings.Builder, g storeGroup) {
	for _, m := range g.members {
		pieces := []piece{{text: visible(m.instance)}}
		if m.anchors != "" {
			pieces = append(pieces, prose(" ("+m.anchors+")")...)
		}
		writeFlow(b, subIndent, widthOf(subIndent), widthOf(memberIndent), pieces)
		if m.command != "" {
			writeLabelledAt(b, memberIndent, "run:", []piece{{text: visible(m.command)}})
		}
	}
	if g.fix != nil && g.fix.Command != "" {
		writeLabelled(b, "run:", []piece{{text: visible(g.fix.Command)}})
	}
}

// writeChain prints the certificates one server presented, underneath the row
// that carries them.
//
// IT IS THE ONE PLACE THIS RENDERER GOES TWO LEVELS DEEP, and the reason is that
// a chain is the product rather than a detail of it. Everything else a finding
// carries fits in the value column beside its summary; four certificates with
// their issuers and their fingerprints do not, and squeezing them in would mean
// dropping the fingerprints - which is the evidence somebody came here for.
//
// ONE BLOCK PER RUN, NOT ONE PER ADDRESS - ADR45. The rows for the other
// addresses say in their summary whether they presented the same certificate,
// and that sentence is all they need: the chains were measured to be identical
// on a healthy network, and a difference is visible from the fingerprint alone.
//
// THE FINGERPRINT IS PRINTED WHOLE. Shortening it would be the quiet kind of
// truncation docs/19 section 4 forbids, and a half fingerprint cannot be
// compared against anything.
//
// EVERY VALUE GOES THROUGH visible BECAUSE ALL OF IT IS SOMEBODY ELSE'S. A
// subject arrives from the network and is exactly where an escape sequence would
// be planted to make one distinguished name read as another.
func writeChain(b *strings.Builder, finding report.Finding) {
	if finding.TLSHandshake == nil || len(finding.TLSHandshake.Chain) == 0 {
		return
	}
	chain := finding.TLSHandshake.Chain
	indexWidth := widthOf(fmt.Sprintf("%d", len(chain)))
	blank := pad("", indexWidth)

	for i, certificate := range chain {
		subject := subjectLine(certificate)
		if certificate.IsCA {
			// The basic constraint as presented, said in the row rather than in a
			// column of its own: a chain is normally one leaf and some
			// authorities, so the exception is what is worth marking.
			subject += "  (CA)"
		}
		writeTrimmed(b, fmt.Sprintf("        %s  %s", pad(fmt.Sprintf("%d", i+1), indexWidth), subject))
		if names := namesLine(certificate); names != "" {
			// THE ONE LIST IN A CHAIN WITH NO LIMIT. A certificate shared by a
			// content network names a hundred hosts and more, so this wraps
			// between names and lines up under the first one.
			pieces := []piece{{text: names}}
			if len(certificate.DNSNames) > 0 {
				pieces = items(visibleAll(certificate.DNSNames))
			}
			lead := fmt.Sprintf("%s%s  names      ", subIndent, blank)
			writeFlow(b, lead, widthOf(lead), widthOf(lead), pieces)
		}
		writeTrimmed(b, fmt.Sprintf("        %s  issued by  %s", blank, visible(certificate.Issuer)))
		writeTrimmed(b, fmt.Sprintf("        %s  sha256     %s", blank, visible(certificate.FingerprintSHA256)))
		// Reported, never judged - the dates are shown and nothing here decides
		// what they mean, because that depends on a clock this program does not
		// own.
		writeTrimmed(b, fmt.Sprintf("        %s  valid      %s to %s", blank,
			certificate.NotBefore.UTC().Format(time.RFC3339),
			certificate.NotAfter.UTC().Format(time.RFC3339)))
	}
}

// subjectLine is what to print where the subject goes, INCLUDING when there is
// no subject.
//
// AN EMPTY SUBJECT IS LEGAL AND A BLANK LINE WOULD READ AS A DEFECT IN THIS TOOL
// - ADR47. RFC 5280 requires an empty subject when the identity lives only in a
// critical subjectAltName, so the page has to say which of the two situations it
// is looking at rather than leaving a gap the reader has to interpret.
func subjectLine(certificate report.Certificate) string {
	switch {
	case certificate.Subject != "":
		return visible(certificate.Subject)
	case len(certificate.DNSNames) > 0:
		return "(no subject - identified by the names below, which RFC 5280 requires)"
	}
	return "(no subject and no DNS names)"
}

// namesLine is what the certificate says it is FOR, or the empty string when
// there is nothing worth a line.
//
// THIS IS THE FIELD A MODERN CLIENT MATCHES ON - RFC 6125 section 6.4.4 forbids
// matching on the common name when these are present - so a page showing only
// the subject was showing the deprecated half of the answer.
//
// AN AUTHORITY WITH NO NAMES GETS NO LINE, and a leaf with none gets one saying
// so. A certification authority is not issued for a host name, so silence there
// is the ordinary state; on a leaf it is the whole reason a client might refuse
// the server, and a missing line would hide it.
func namesLine(certificate report.Certificate) string {
	if len(certificate.DNSNames) == 0 {
		if certificate.IsCA {
			return ""
		}
		// Of the DNS names alone: a certificate issued for an address has no
		// other kind, and the report does not carry the addresses (OBS286).
		return "no DNS names"
	}
	shown := make([]string, 0, len(certificate.DNSNames))
	for _, name := range certificate.DNSNames {
		if name == "" {
			// Written out, because a line of nothing is no line, and the subject
			// above may have sent the reader to the names below.
			name = "(an empty name)"
		}
		shown = append(shown, visible(name))
	}
	return strings.Join(shown, ", ")
}

// writeNotes prints what the run did not do. It prints the heading even when
// there is nothing under it, because an absent section reads as an absent
// question, and "nothing was skipped" is an answer worth seeing.
func (t Terminal) writeNotes(b *strings.Builder, r report.Report) {
	b.WriteString("\nNOTES\n")
	if len(r.Notes) == 0 {
		b.WriteString("  nothing was skipped and nothing was left undetermined\n")
		return
	}
	for _, note := range notesForPeople(r.Notes) {
		var pieces []piece
		if note.Layer != "" {
			pieces = append(pieces, piece{text: visible(string(note.Layer)), gap: 1})
		}
		if note.Field != "" {
			pieces = append(pieces, piece{text: visible(note.Field), gap: 1})
		}
		pieces = append(pieces, piece{text: "[" + visible(string(note.Kind)) + "]", gap: 1})
		if detail := prose(visible(note.Detail)); len(detail) > 0 {
			detail[0].gap++
			pieces = append(pieces, detail...)
		}
		pieces[0].gap = 0
		writeFlow(b, "  - ", 4, 4, pieces)
	}
}

// badge is the marker for a status, taken from the dictionary. No call site in
// this file writes a glyph, and the guard on literal appearance is what keeps
// that true rather than anybody's care.
func (t Terminal) badge(s status.Status) string {
	return Paint(s, t.Color, Of(s).Marker(t.Glyph))
}

// widthOf is the column width of a string, COUNTED IN RUNES.
//
// The unit is named because the standard of code requires every place that
// measures or cuts text to say which one it uses - bytes, code points and
// grapheme clusters are three different numbers. This counted bytes, which is
// the same number only while everything in the column is ASCII. Everything is
// today: layer identifiers, status words and the names in the registry. The
// trust matrix brings paths from somebody else's machine into a column, with an
// account name that may be in Cyrillic or CJK, and byte counting would have
// misaligned the table there and looked like a defect in that layer.
//
// A rune is not a display cell either, and that limit is stated rather than
// hidden: a wide character occupies two columns in a terminal and one rune here.
// Closing that needs a width table this program does not carry and will not add
// for the sake of alignment.
func widthOf(s string) int { return utf8.RuneCountInString(s) }

func pad(s string, width int) string {
	if widthOf(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-widthOf(s))
}
