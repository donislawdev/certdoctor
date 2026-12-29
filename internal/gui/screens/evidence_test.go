package screens

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// labels are the names of rows, in their order.
func labels(rows []parts.FieldRow) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Label)
	}
	return out
}

// TestARowShowsOnlyWhatWasEstablished - nothing the report did not establish
// gets a row: nothing negotiated in a handshake that did not finish, no time
// for an attempt that took none, no resolver for the view that names none.
func TestARowShowsOnlyWhatWasEstablished(t *testing.T) {
	for _, c := range []struct {
		label   string
		finding document.Finding
		want    []words.Key
	}{
		{"a handshake that did not finish", document.Finding{Handshake: &document.Handshake{Version: "TLS 1.3"}}, nil},
		// A REFUSAL FOR WANT OF A CLIENT CERTIFICATE KEEPS WHAT WAS AGREED - ADR161.
		{"a server that refused us without a client certificate", document.Finding{Handshake: &document.Handshake{
			Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", ClientCertificate: true}},
			[]words.Key{words.EvVersion, words.EvCipher, words.EvClientCertificate}},
		{"a finished handshake", document.Finding{Handshake: &document.Handshake{Completed: true, Version: "TLS 1.3",
			Cipher: "TLS_AES_128_GCM_SHA256", ClientCertificate: true}},
			[]words.Key{words.EvVersion, words.EvCipher, words.EvClientCertificate}},
		{"an attempt that took no time", document.Finding{Connect: &document.Connect{Port: 443}}, []words.Key{words.EvPort}},
		{"the system's view", document.Finding{Lookup: &document.Lookup{Addresses: []string{"192.0.2.1"}, DurationMS: 8}},
			[]words.Key{words.EvAddresses, words.EvTook}},
		{"a variable set to nothing", document.Finding{Variable: &document.Variable{Name: "X", Set: true}}, nil},
		{"a proxy setting with its notes", document.Finding{Proxy: &document.Proxy{}, Caveats: []string{"a", "b"}},
			[]words.Key{words.EvNote, words.EvNote}},
		{"a finding of no kind the window knows", document.Finding{Kind: "later", Summary: "s"}, nil},
	} {
		var want []string
		for _, k := range c.want {
			want = append(want, words.T(k))
		}
		if got := labels(evidenceRows(c.finding)); !slices.Equal(got, want) {
			t.Errorf("%s: rows %q, want %q", c.label, got, want)
		}
	}
}

// TestTheProxyLayersRowsSayWhereTheTargetGoes - the rows under a proxy
// setting, a PAC script and a proxy asked about sign-in, with the reading of
// the exceptions in words, since a yes is easy to read backwards.
func TestTheProxyLayersRowsSayWhereTheTargetGoes(t *testing.T) {
	for _, c := range []struct {
		label   string
		finding document.Finding
		want    []parts.FieldRow
	}{
		{"a proxy setting", document.Finding{Proxy: &document.Proxy{Selected: "proxy.example:8080",
			Readings: []document.Reading{{Rule: "curl", Bypasses: true}, {Rule: "dotnet"}}}},
			[]parts.FieldRow{{Label: words.T(words.EvProxy), Value: "proxy.example:8080"},
				{Label: words.T(words.EvReadings), Value: "curl: direct, dotnet: via proxy"}}},
		{"a PAC script", document.Finding{Script: &document.Script{Selected: "PROXY proxy.example:3128", Asked: []string{"a.example", "b.example"}}},
			[]parts.FieldRow{{Label: words.T(words.EvSends), Value: "PROXY proxy.example:3128"},
				{Label: words.T(words.EvAsked), Value: "a.example, b.example"}}},
		{"a proxy asked about sign-in", document.Finding{Challenge: &document.Challenge{Endpoint: "proxy.example:8080",
			Schemes: []string{"Negotiate", "Basic"}}, Caveats: []string{"only asked"}},
			[]parts.FieldRow{{Label: words.T(words.EvEndpoint), Value: "proxy.example:8080"},
				{Label: words.T(words.EvOffered), Value: "Negotiate, Basic"}, {Label: words.T(words.EvNote), Value: "only asked"}}},
	} {
		if got := evidenceRows(c.finding); !slices.Equal(got, c.want) {
			t.Errorf("%s: rows %+v, want %+v", c.label, got, c.want)
		}
	}
}

// TestALayerWithNothingToListSaysSo - a page with no finding, no name and no
// store says so rather than standing empty.
func TestALayerWithNothingToListSaysSo(t *testing.T) {
	newApp(t)
	page := strings.Join(texts(layerDetail(document.Layer{ID: "L9", Name: "Nothing", Status: document.Pass}, -1, nil)), "\n")
	if !strings.Contains(page, words.T(words.EmptyLayer)) {
		t.Errorf("an empty layer reads %q", page)
	}
}

// TestWhoSignedItEndsWithItsNote - the note on what the answer does not settle
// is the last row, with an inspection product named or not (inviolable rule
// 21: the heuristic is named as one wherever the answer is).
func TestWhoSignedItEndsWithItsNote(t *testing.T) {
	for _, a := range []document.Authority{
		{Issuer: "CN=a", LeafFingerprint: "ff", HeldBy: []string{"git"}, Caveat: "only a count"},
		{Issuer: "CN=mitmproxy", LeafFingerprint: "ff", NotHeldBy: []string{"java"}, Inspection: "mitmproxy", By: "CN", Caveat: "only a count"},
	} {
		rows := evidenceRows(document.Finding{Authority: &a})
		if last := rows[len(rows)-1]; last.Label != words.T(words.EvNote) || last.Value != a.Caveat {
			t.Errorf("%s: the last row is %+v", a.Issuer, last)
		}
	}
}

// TestTheStoresAreOneParagraphEach - ADR160: the stores that hold the signer,
// and the ones that do not, are one row each under their label, every store
// whole and in its order, so twelve stores take a paragraph rather than twelve
// lines above the matrix.
func TestTheStoresAreOneParagraphEach(t *testing.T) {
	held := []string{`system-store CurrentUser`}
	refused := []string{`java C:\Program Files\Java\jre1.8.0_503`, `git C:\Program Files\Git\cmd\git.exe`}
	rows := evidenceRows(document.Finding{Authority: &document.Authority{HeldBy: held, NotHeldBy: refused}})
	want := []parts.FieldRow{
		{Label: words.T(words.EvHeldBy), Value: held[0]},
		{Label: words.T(words.EvNotHeldBy), Value: refused[0] + ", " + refused[1]},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows %+v, want %+v", rows, want)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d is %+v, want %+v", i, rows[i], want[i])
		}
	}
}

// TestACertificateSaysWhatAnEmptyFieldMeans - an empty subject is legal
// (ADR47) and is said to be empty, and with no host names either the
// certificate says nothing of what it is for.
func TestACertificateSaysWhatAnEmptyFieldMeans(t *testing.T) {
	for _, c := range []struct {
		label string
		cert  document.Certificate
		note  words.Key
	}{
		{"names and no subject", document.Certificate{Names: []string{"a.example"}}, words.CertNoSubject},
		{"neither", document.Certificate{}, words.CertNoSubjectNoNames},
	} {
		rows := certificateRows(c.cert)
		if rows[0].Value != words.T(words.CertNone) || rows[0].Note != words.T(c.note) {
			t.Errorf("%s: the subject reads %+v", c.label, rows[0])
		}
		if c.cert.Names == nil && rows[1].Value != words.T(words.CertNone) {
			t.Errorf("%s: the host names read %+v", c.label, rows[1])
		}
	}
}

// TestADateIsWrittenAsTheCertificateToolWritesIt - and one the window cannot
// read is shown as the document wrote it, never dropped.
func TestADateIsWrittenAsTheCertificateToolWritesIt(t *testing.T) {
	if got := when("2015-04-12T23:59:59Z"); got != "2015-04-12 23:59:59 UTC" {
		t.Errorf("read %q", got)
	}
	if got := when("2015-04-13T01:59:59+02:00"); got != "2015-04-12 23:59:59 UTC" {
		t.Errorf("an offset read as %q", got)
	}
	if got := when("April 2015"); got != "April 2015" {
		t.Errorf("a date the window cannot read became %q", got)
	}
}

// TestALayersPageShowsItsEvidence draws the pages of a real report: the
// chain on L4, a card a certificate, the variables nobody set as one
// paragraph on L0, the notes of the proxy settings on L2.
func TestALayersPageShowsItsEvidence(t *testing.T) {
	newApp(t)
	r := fixture(t, "example-com.json")
	page := func(id string) string {
		for _, l := range r.Layers {
			if l.ID == id {
				return strings.Join(texts(layerDetail(l, -1, nil)), "\n")
			}
		}
		t.Fatalf("no layer %s", id)
		return ""
	}
	l4 := page("L4")
	for i, title := range []string{"Certificate 1", "Certificate 2", "Certificate 3", "Certificate 4"} {
		if !strings.Contains(l4, title) {
			t.Errorf("L4 has no card %d", i+1)
		}
	}
	if strings.Contains(l4, "Certificate 5") || !strings.Contains(l4, "TLS 1.3") {
		t.Error("L4 shows another chain than the report's, or not what was negotiated")
	}
	l0 := page("L0")
	if !strings.Contains(l0, words.T(words.NotSetCard)) || strings.Contains(l0, "HTTPS_PROXY is not set") ||
		!strings.Contains(l0, "HTTPS_PROXY") || !strings.Contains(l0, "NODE_USE_SYSTEM_CA is set") {
		t.Error("L0 does not set apart the variables nobody set, or loses the one that is set")
	}
	if !strings.Contains(page("L2"), words.T(words.EvNote)) {
		t.Error("L2 shows none of the notes its proxy settings carry")
	}
}
