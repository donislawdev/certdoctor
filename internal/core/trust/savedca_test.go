package trust

import (
	"errors"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// --save-ca - ADR166. EVERY "NOTHING SAVED" TEST HERE HAS A POSITIVE TWIN ON
// THE SAME FIXTURE - OBS56: a layer that never called the port would satisfy
// every refusal below and look exactly like a careful one.

// aFingerprint is a whole SHA-256 fingerprint beginning with the given eight
// characters, so a test can tell which anchor an alias was made from.
func aFingerprint(first8 string) string { return first8 + strings.Repeat("0", 56) }

// anAnchor is an authority a store holds. The bytes are not a certificate,
// because nothing in this layer parses them: it hands them to the port.
func anAnchor(commonName, first8 string, selfSigned bool) report.Anchor {
	return report.Anchor{
		DER:               []byte(commonName),
		CommonName:        commonName,
		FingerprintSHA256: aFingerprint(first8),
		SelfSigned:        selfSigned,
	}
}

// holding is a store that closed the chain at the given anchor.
func holding(runtime, instance string, anchor report.Anchor) row {
	store := holder(runtime, instance, "/etc/ssl/"+runtime+".crt")
	store.Anchor = &anchor
	return row{store: store}
}

// refusingJava is the row whose command names the saved file and its alias.
func refusingJava() row {
	return row{store: aRefusedStore("java", "/usr/lib/jvm/java-21",
		"/usr/lib/jvm/java-21/lib/security/cacerts")}
}

// saveCall is one call to the port, as a test's port recorded it.
type saveCall struct {
	authority report.Anchor
	from      string
	avoid     []string
}

// recordingPort answers with path, or with fail when it is not nil.
func recordingPort(calls *[]saveCall, path string, fail error) SaveAuthority {
	return func(authority report.Anchor, from string, avoid []string) (string, error) {
		*calls = append(*calls, saveCall{authority: authority, from: from, avoid: avoid})
		if fail != nil {
			return "", fail
		}
		return path, nil
	}
}

// javaFixIn is the command on the java row of a finished list.
func javaFixIn(t *testing.T, findings []report.Finding) *report.Fix {
	t.Helper()
	for _, f := range findings {
		if f.TrustStore != nil && f.TrustStore.Runtime == "java" {
			if f.TrustStore.Fix == nil {
				t.Fatal("the refused java row carries no command")
			}
			return f.TrustStore.Fix
		}
	}
	t.Fatal("no java row in the findings")
	return nil
}

func TestTheCommandsNameTheSavedFileOnlyOnceItWasWritten(t *testing.T) {
	rows := []row{holding(report.RuntimeSystemStore, "", anAnchor("Corp Root CA", "3f2a1b9c", true)), refusingJava()}

	t.Run("the file was written", func(t *testing.T) {
		var calls []saveCall
		in := full()
		in.Machine = posix()
		in.SaveAuthority = recordingPort(&calls, "/home/jdoe/corp root.pem", nil)
		findings, notes := in.findingsFrom(rows, true, true)
		if len(calls) != 1 {
			t.Fatalf("the port was called %d times, want once", len(calls))
		}
		if notes != nil {
			t.Errorf("a saved file left a note: %v", notes)
		}
		fix := javaFixIn(t, findings)
		for _, want := range []string{"'/home/jdoe/corp root.pem'", "-alias 'corp-root-ca-3f2a1b9c' "} {
			if !strings.Contains(fix.Command, want) {
				t.Errorf("the command %q does not carry %q", fix.Command, want)
			}
		}
		if len(fix.Placeholders) != 0 {
			t.Errorf("a command naming a written file still asks for %v", fix.Placeholders)
		}
		if fix.AliasFrom == nil || fix.AliasFrom.FingerprintSHA256 != aFingerprint("3f2a1b9c") {
			t.Error("the command does not say which authority its alias was made from, so --redact cannot rebuild it")
		}
	})

	t.Run("the write failed", func(t *testing.T) {
		var calls []saveCall
		in := full()
		in.Machine = posix()
		in.SaveAuthority = recordingPort(&calls, "/home/jdoe/ca.pem", errors.New("the disk is full"))
		findings, notes := in.findingsFrom(rows, true, true)
		fix := javaFixIn(t, findings)
		if strings.Contains(fix.Command, "/home/jdoe/ca.pem") {
			t.Errorf("a command names a file that was never written: %q", fix.Command)
		}
		for _, want := range []string{"<certificate.pem>", "<alias>"} {
			if !strings.Contains(fix.Command, want) || !contains(fix.Placeholders, want) {
				t.Errorf("the command %q does not ask for %s", fix.Command, want)
			}
		}
		if len(notes) != 1 || notes[0].Kind != report.NoteSkipped ||
			notes[0].Detail != UnsavedPrefix+"the disk is full" {
			t.Errorf("the failed write is not said as one note in the port's own words: %v", notes)
		}
	})
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestOnlyACertificateAStoreHereAcceptedIsSaved(t *testing.T) {
	root := anAnchor("Root", "aaaaaaaa", true)
	intermediate := anAnchor("Issuing", "bbbbbbbb", false)
	other := anAnchor("Other Root", "cccccccc", true)

	refusedWithAnAnchor := holding("curl", "/usr/bin/curl", root)
	no := false
	refusedWithAnAnchor.store.TrustsPresentedChain = &no
	unassessed := holding("git", "/usr/bin/git", root)
	unassessed.store.NotAssessed = "the probe timed out"
	broken := holding("python", "/usr/bin/python3", anAnchor("Root", "not-hex!", true))

	cases := []struct {
		name string
		rows []row
		want string // the first eight of the fingerprint, empty for nothing saved
		from string
	}{
		{"a self-signed anchor wins over the platform's intermediate",
			[]row{holding(report.RuntimeSystemStore, "", intermediate), holding("node", "/usr/bin/node", root)},
			"aaaaaaaa", "node /usr/bin/node"},
		{"between two self-signed anchors the platform's store wins",
			[]row{holding("node", "/usr/bin/node", other), holding(report.RuntimeSystemStore, "CurrentUser", root)},
			"aaaaaaaa", report.RuntimeSystemStore + " CurrentUser"},
		{"otherwise report order",
			[]row{holding("curl", "/usr/bin/curl", other), holding("node", "/usr/bin/node", root)},
			"cccccccc", "curl /usr/bin/curl"},
		{"a refusing store, an unassessed one and a broken anchor are not sources",
			[]row{refusedWithAnAnchor, unassessed, broken, holding("pip", "/usr/bin/pip", other)},
			"cccccccc", "pip /usr/bin/pip"},
		{"none of them is a source", []row{refusedWithAnAnchor, unassessed, broken}, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, from, found := authorityToSave(c.rows)
			if found != (c.want != "") {
				t.Fatalf("found %v, want %v", found, c.want != "")
			}
			if !found {
				return
			}
			if got.FingerprintSHA256 != aFingerprint(c.want) || from != c.from {
				t.Errorf("chose %s from %q, want %s from %q", got.FingerprintSHA256[:8], from, c.want, c.from)
			}
		})
	}
}

func TestARunThatCannotSaveSaysWhyAndOneNotAskedSaysNothing(t *testing.T) {
	refusedOnly := []row{refusingJava()}

	var calls []saveCall
	in := full()
	in.Machine = posix()
	in.SaveAuthority = recordingPort(&calls, "/home/jdoe/ca.pem", nil)
	_, notes := in.findingsFrom(refusedOnly, true, true)
	if len(calls) != 0 {
		t.Errorf("the port was called with nothing a store here trusts: %v", calls)
	}
	if len(notes) != 1 || notes[0].Detail != unsavedNoTrust {
		t.Errorf("nothing trusted is not said as the one note for it: %v", notes)
	}

	in.SaveAuthority = nil
	findings, notes := in.findingsFrom(refusedOnly, true, true)
	if notes != nil {
		t.Errorf("a run not asked to save carries a note about saving: %v", notes)
	}
	if fix := javaFixIn(t, findings); !contains(fix.Placeholders, "<certificate.pem>") {
		t.Errorf("without --save-ca the command still has to ask for the file: %q", fix.Command)
	}

	in.SaveAuthority = recordingPort(&calls, "/home/jdoe/ca.pem", nil)
	in.Plaintext = true
	if got := Ask(t.Context(), in); len(got.Notes) != 1 || got.Notes[0].Detail != unsavedPlaintext {
		t.Errorf("a target without TLS does not say why nothing was saved: %v", got.Notes)
	}
}

func TestTheFilesTheStoresReadAreHandedOverToBeLeftAlone(t *testing.T) {
	file := holding("curl", "/usr/bin/curl", anAnchor("Root", "aaaaaaaa", true))
	platform := holding(report.RuntimeSystemStore, "", anAnchor("Root", "aaaaaaaa", true))
	platform.store.StoreForm = report.StoreSystem
	platform.store.StorePath = ""
	// The path in a distribution is not a path on this machine.
	distribution := holding(report.RuntimeWSL, "Ubuntu", anAnchor("Root", "aaaaaaaa", true))
	distribution.store.StorePath = "/etc/ssl/certs/ca-certificates.crt"
	got := filesRead([]row{file, platform, distribution}, Machine{NodeExtraCACerts: "/etc/node-extra.pem"})
	want := []string{"/etc/ssl/curl.crt", "/etc/node-extra.pem"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("files read %v, want %v", got, want)
	}
}

func TestTheAliasIsTheNameForAPersonAndTheFingerprintForTheStore(t *testing.T) {
	cases := []struct{ name, commonName, want string }{
		{"a plain name", "mitmproxy", "mitmproxy-3f2a1b9c"},
		{"spaces and capitals", "Corp Root CA 2024", "corp-root-ca-2024-3f2a1b9c"},
		{"punctuation at both ends", "--Corp.Root--", "corp-root-3f2a1b9c"},
		{"letters outside ASCII leave a gap", "Za\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87 CA", "za-ca-3f2a1b9c"},
		{"no name at all", "", "authority-3f2a1b9c"},
		{"nothing left after the rule", "\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87", "authority-3f2a1b9c"},
		{"a long name stops at the cap", strings.Repeat("a", 60), strings.Repeat("a", 40) + "-3f2a1b9c"},
		{"a hyphen never pushes past the cap", strings.Repeat("a", 39) + " b", strings.Repeat("a", 39) + "-3f2a1b9c"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := AliasOf(c.commonName, aFingerprint("3f2a1b9c")); got != c.want {
				t.Errorf("AliasOf(%q) = %q, want %q", c.commonName, got, c.want)
			}
		})
	}
}

// A saved file whose path no command here can quote gets no command, rather
// than a command that breaks on it - the entry point refuses such a path before
// the run, so this is the layer not trusting that it did. The twin with a plain
// path carries the path, so the refusal is about the character alone.
func TestASavedFileNoCommandCanQuoteGetsNoCommand(t *testing.T) {
	rows := map[string]report.TrustStore{
		"the Windows store": {Runtime: report.RuntimeSystemStore, Instance: "CurrentUser", StoreForm: report.StoreSystem},
		"python on Windows": {Runtime: report.RuntimePython, StoreForm: report.StoreSystem},
		"node's own list":   {Runtime: report.RuntimeNode, StoreForm: report.StoreBuiltin},
	}
	for name, store := range rows {
		store.TrustFailure = report.UnknownAuthority
		for path, quotable := range map[string]bool{`C:\certs\ca%USERNAME%.pem`: false, `C:\certs\corp root.pem`: true} {
			if Quotable("windows", path) != quotable {
				t.Errorf("Quotable says %v of %s", !quotable, path)
			}
			fix, withheld := fixFor(store, true, false, Machine{OS: "windows", Certificate: path})
			switch {
			case !quotable && (fix != nil || withheld != unwritablePath):
				t.Errorf("%s: a path no command can quote gave %+v, %q", name, fix, withheld)
			case quotable && (fix == nil || !strings.Contains(fix.Command, path)):
				t.Errorf("%s: a plain saved path is not in the command: %+v, %q", name, fix, withheld)
			}
		}
	}
	node := rows["node's own list"]
	node.TrustFailure = report.UnknownAuthority
	fix, _ := fixFor(node, true, false, Machine{OS: "linux", Certificate: "/srv/ca.pem"})
	if fix == nil || !strings.Contains(fix.Caveat, "has to stay where it is") {
		t.Errorf("node is not told the saved file has to stay put: %+v", fix)
	}
}
