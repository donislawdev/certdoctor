package screens

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// What a layer's page shows under a finding's sentence: the evidence the
// report carries for it, as the terminal prints it under the row - the value,
// who signed the chain, the notes (internal/adapter/render/terminal.go,
// writeFindings) - and the chain, a card a certificate. Worked out apart from
// the page, so the rows can be checked without a window.

// evidenceRows are the rows under one finding's sentence: its value, then the
// report's notes on what the finding does not settle. A finding the window
// has no evidence for has none, and its sentence stands alone.
func evidenceRows(f document.Finding) []parts.FieldRow {
	var rows rowList
	switch {
	case f.Variable != nil:
		rows.add(words.EvValue, f.Variable.Value)
	case f.Lookup != nil:
		rows.add(words.EvResolver, f.Lookup.Resolver)
		rows.add(words.EvAddresses, strings.Join(f.Lookup.Addresses, ", "))
		rows.add(words.EvTook, took(f.Lookup.DurationMS))
	case f.Connect != nil:
		rows.add(words.EvPort, strconv.Itoa(f.Connect.Port))
		rows.add(words.EvTook, took(f.Connect.DurationMS))
	case f.Handshake != nil:
		rows.handshake(*f.Handshake)
	case f.Authority != nil:
		rows.authority(*f.Authority)
	case f.Proxy != nil:
		rows.add(words.EvProxy, f.Proxy.Selected)
		rows.add(words.EvReadings, readings(f.Proxy.Readings))
	case f.Script != nil:
		rows.add(words.EvSends, f.Script.Selected)
		rows.add(words.EvAsked, strings.Join(f.Script.Asked, ", "))
	case f.Challenge != nil:
		rows.add(words.EvEndpoint, f.Challenge.Endpoint)
		rows.add(words.EvOffered, strings.Join(f.Challenge.Schemes, ", "))
	}
	for _, c := range f.Caveats {
		rows.add(words.EvNote, c)
	}
	return rows
}

// rowList collects rows and leaves out a value nothing established - a row
// with an empty value would read as a value of nothing.
type rowList []parts.FieldRow

func (l *rowList) add(label words.Key, value string) {
	l.addNoted(label, value, "")
}

func (l *rowList) addNoted(label words.Key, value, note string) {
	if value != "" {
		*l = append(*l, parts.FieldRow{Label: words.T(label), Value: value, Note: note})
	}
}

// handshake is what was negotiated, and nothing when nothing was: a version
// beside a handshake that never happened would measure nothing. Why it did not
// finish is in the sentence. A server that refused us for want of a client
// certificate negotiated before it refused, and the document carries what it
// did - ADR161 - so that refusal is the one unfinished handshake shown.
func (l *rowList) handshake(h document.Handshake) {
	if !h.Completed && !h.ClientCertificate {
		return
	}
	l.add(words.EvVersion, h.Version)
	l.add(words.EvCipher, h.Cipher)
	l.add(words.EvALPN, h.ALPN)
	if h.ClientCertificate {
		l.add(words.EvClientCertificate, words.T(words.EvClientCertificateAsked))
	}
}

// authority is who signed the leaf, the stores that hold that signer and the
// ones that do not, and - last and on every row - what that does not settle,
// the heuristic named as one (inviolable rule 21).
//
// THE STORES ARE ONE PARAGRAPH EACH - ADR160, decided by the owner 2026-12-02,
// the way the variables nobody set are (ADR137). One store a line took twelve
// lines above the matrix on the development machine. A value is drawn by
// parts.Path, which breaks only after a separator of a path or at a space, as
// the matrix draws who chose a store (ADR139).
func (l *rowList) authority(a document.Authority) {
	l.add(words.EvSignedBy, a.Issuer)
	l.add(words.EvLeaf, a.LeafFingerprint)
	l.add(words.EvHeldBy, strings.Join(a.HeldBy, ", "))
	l.add(words.EvNotHeldBy, strings.Join(a.NotHeldBy, ", "))
	if a.Inspection != "" {
		l.add(words.EvInspection, fmt.Sprintf(words.T(words.EvInspectionNamed), a.Inspection, a.By))
	}
	l.add(words.EvNote, a.Caveat)
}

// readings say, for each program's reading of the exceptions, whether the
// target goes past the proxy - in words, because a yes is easy to read
// backwards: an exception that matches means the proxy is NOT used.
func readings(rs []document.Reading) string {
	said := make([]string, 0, len(rs))
	for _, r := range rs {
		way := words.T(words.EvViaProxy)
		if r.Bypasses {
			way = words.T(words.EvDirect)
		}
		said = append(said, fmt.Sprintf(words.T(words.EvReading), r.Rule, way))
	}
	return strings.Join(said, ", ")
}

// took is the time a step took, or nothing when the report gives none: a
// time beside an attempt nobody made would measure nothing.
func took(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return fmt.Sprintf(words.T(words.EvMilliseconds), ms)
}

// chainCards are the certificates a server presented, a card each in the
// order it sent them, drawn as the certificate tool draws its own (GUI rule
// 2). Shown, never judged: the dates are what the certificates say, and what
// they mean is the layers' sentences, not a clock of this window's.
func chainCards(chain []document.Certificate) []fyne.CanvasObject {
	cards := make([]fyne.CanvasObject, 0, len(chain))
	for i, c := range chain {
		cards = append(cards, parts.Card(fmt.Sprintf(words.T(words.CertTitle), i+1), nil, parts.Fields(certificateRows(c))))
	}
	return cards
}

// certificateRows are one certificate's rows. An empty subject is legal
// (ADR47) and says so rather than leaving a gap that would read as a fault of
// this window.
func certificateRows(c document.Certificate) []parts.FieldRow {
	var rows rowList
	switch {
	case c.Subject != "":
		rows.add(words.CertSubject, c.Subject)
	case len(c.Names) > 0:
		rows.addNoted(words.CertSubject, words.T(words.CertNone), words.T(words.CertNoSubject))
	default:
		rows.addNoted(words.CertSubject, words.T(words.CertNone), words.T(words.CertNoSubjectNoNames))
	}
	names := strings.Join(c.Names, ", ")
	if names == "" {
		names = words.T(words.CertNone)
	}
	rows.add(words.CertNames, names)
	rows.add(words.CertIssuer, c.Issuer)
	rows.add(words.CertFrom, when(c.NotBefore))
	rows.add(words.CertUntil, when(c.NotAfter))
	rows.add(words.CertFingerprint, c.Fingerprint)
	authority := words.T(words.CertAuthorityNo)
	if c.Authority {
		authority = words.T(words.CertAuthorityYes)
	}
	rows.add(words.CertAuthority, authority)
	return rows
}

// when is a date from the document in the words the certificate tool writes
// one in. A date the window cannot read is shown as the document wrote it,
// not dropped.
func when(rfc3339 string) string {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return t.UTC().Format(words.T(words.CertClock))
}

// notSetCard is the paragraph of the variables nobody set (ADR137), names and
// nothing else: a name is data, so the paragraph breaks between names.
func notSetCard(names []string) fyne.CanvasObject {
	return parts.Card(words.T(words.NotSetCard), countOf(len(names)),
		parts.Para(parts.BodyMuted, words.T(words.NotSetLead)),
		parts.Para(parts.Body, strings.Join(names, ", ")),
	)
}
