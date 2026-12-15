package run

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// THE HALF THAT MUST BE MASKED AND THE HALF THAT MUST NOT ARE BOTH CHECKED. A
// rule enforced in one direction only can be satisfied by a function that masks
// everything, which would strip the evidence the matrix exists to carry.
func TestMaskingTakesThePathAndLeavesTheEvidence(t *testing.T) {
	// The name is registered as sensitive so this test proves the FIELD travels
	// through masking - what redaction knows about is a separate question, and
	// OBS70 records that the account name is not supplied to it yet.
	redaction := redact.New(redact.Everything, redact.Host("jdoe"))
	trusts := true
	store := report.TrustStore{
		Runtime:              "curl",
		Instance:             `C:\Users\jdoe\tools\curl.exe`,
		Variant:              "",
		Architecture:         "x64",
		StorePath:            `C:\Users\jdoe\certs\bundle.crt`,
		StoreForm:            report.StoreFile,
		Backend:              "openssl",
		TrustAnchorCount:     150,
		TrustsPresentedChain: &trusts,
		SelectedBy:           []string{"PATH"},
	}
	finding := report.Finding{
		Kind:       report.FindingTrustStore,
		Summary:    "curl trusts the presented chain",
		Source:     report.SourceDetected,
		TrustStore: &store,
	}

	Options{Redaction: redaction}.maskFinding(&finding)
	body := finding.TrustStore

	if strings.Contains(body.StorePath, "jdoe") {
		t.Errorf("the account name survived in the store path: %q", body.StorePath)
	}
	// For curl the thing telling two instances apart IS the path to the binary,
	// which is the easy one to miss.
	if strings.Contains(body.Instance, "jdoe") {
		t.Errorf("the account name survived in the instance: %q", body.Instance)
	}
	if body.TrustAnchorCount != 150 {
		t.Errorf("the anchor count was altered to %d - it names nobody and is evidence", body.TrustAnchorCount)
	}
	if body.Backend != "openssl" || body.Architecture != "x64" || body.Runtime != "curl" {
		t.Errorf("a field from a closed list was masked: %+v", *body)
	}
	if len(body.SelectedBy) != 1 || body.SelectedBy[0] != "PATH" {
		t.Errorf("the names of the deciding variables were masked: %v", body.SelectedBy)
	}
	// The body is REPLACED rather than written through, so the evidence a layer
	// handed over is not rewritten underneath it.
	if store.StorePath == body.StorePath {
		t.Error("masking wrote through the pointer into the layer's own evidence")
	}
}

// A store that could not be read explains itself in English, and the most useful
// such sentence names the file it failed on - which is where a path leaks.
func TestTheReasonAStoreCouldNotBeReadIsMaskedToo(t *testing.T) {
	// The name is registered as sensitive so this test proves the FIELD travels
	// through masking - what redaction knows about is a separate question, and
	// OBS70 records that the account name is not supplied to it yet.
	redaction := redact.New(redact.Everything, redact.Host("jdoe"))
	store := report.TrustStore{
		Runtime:     "git",
		Instance:    "/opt/git",
		StoreForm:   report.StoreSystem,
		NotAssessed: `the bundle at C:\Users\jdoe\certs\bundle.crt could not be read`,
		SelectedBy:  []string{},
	}
	finding := report.Finding{
		Kind:       report.FindingTrustStore,
		Summary:    "git could not be assessed",
		Source:     report.SourceDetected,
		TrustStore: &store,
	}

	Options{Redaction: redaction}.maskFinding(&finding)
	if strings.Contains(finding.TrustStore.NotAssessed, "jdoe") {
		t.Errorf("the account name survived in the reason: %q", finding.TrustStore.NotAssessed)
	}
}

// The detail of a refusal names a certificate out of somebody else's chain, and a
// subject is where a host name lives when it is not in a URL - so it is masked as
// L4 masks the subjects of the chain.
func TestTheDetailOfARefusalIsMaskedToo(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("intranet.example.test"))
	refused := false
	store := report.TrustStore{
		Runtime:              "python",
		Instance:             "/usr/bin/python3",
		StoreForm:            report.StoreSystem,
		TrustsPresentedChain: &refused,
		TrustFailure:         report.NonconformingCertificate,
		RefusalDetail:        "the intermediate CN=intranet.example.test has no authority key identifier",
		SelectedBy:           []string{},
	}
	finding := report.Finding{Kind: report.FindingTrustStore, Summary: "python", Source: report.SourceDetected, TrustStore: &store}

	Options{Redaction: redaction}.maskFinding(&finding)
	if strings.Contains(finding.TrustStore.RefusalDetail, "intranet") {
		t.Errorf("the host survived in the detail of the refusal: %q", finding.TrustStore.RefusalDetail)
	}
	if store.RefusalDetail == finding.TrustStore.RefusalDetail {
		t.Error("masking wrote through the pointer into the layer's own evidence")
	}
}

// The file that switched a program's check off is a path like any other, and a
// path is where an account name lives - ADR169. The setting is a name from the
// program's own documentation and stays as it is.
func TestTheFileThatSwitchedTheCheckOffIsMaskedToo(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("jdoe"))
	off := &report.VerificationOff{Setting: "http.sslVerify", File: `C:\Users\jdoe\.gitconfig`}
	store := report.TrustStore{
		Runtime:         "git",
		Instance:        "/opt/git",
		StoreForm:       report.StoreSystem,
		NotAssessed:     `http.sslVerify is false in C:\Users\jdoe\.gitconfig`,
		SelectedBy:      []string{},
		VerificationOff: off,
	}
	finding := report.Finding{Kind: report.FindingTrustStore, Summary: "git", Source: report.SourceDetected, TrustStore: &store}

	Options{Redaction: redaction}.maskFinding(&finding)
	masked := finding.TrustStore.VerificationOff
	if masked == nil || strings.Contains(masked.File, "jdoe") || masked.Setting != "http.sslVerify" {
		t.Errorf("the file is %+v", masked)
	}
	if off.File != `C:\Users\jdoe\.gitconfig` {
		t.Error("masking wrote through the pointer into the layer's own evidence")
	}
}

// The boundary carries four fields across unchanged - it grades nothing and
// masks nothing, which is what keeps ADR7 and ADR18 true at this seam.
func TestTheTrustBoundaryCarriesTheAnswerUnchanged(t *testing.T) {
	findings := []report.Finding{{Kind: report.FindingTrustStore, Summary: "one"}}
	answer := answerFromTrust(trust.Result{
		Status:   status.Warn,
		Reason:   status.ReasonAccessDenied,
		Detail:   "one store could not be read",
		Findings: findings,
	})

	if answer.Status != status.Warn || answer.Reason != status.ReasonAccessDenied {
		t.Errorf("got %s / %s, want WARN / access_denied", answer.Status, answer.Reason)
	}
	if answer.Detail != "one store could not be read" {
		t.Errorf("detail %q", answer.Detail)
	}
	if len(answer.Findings) != 1 {
		t.Errorf("%d findings crossed, want 1", len(answer.Findings))
	}
}

// TestMaskingTakesThePathOutOfTheCommandToo is the one field where leaving a
// path behind would be worst.
//
// THE COMMAND IS THE LINE MOST LIKELY TO BE PASTED INTO A TICKET, so a store
// path masked in one field and left whole in the command would mean the
// directory travels anyway - in the half somebody copies. The two also have to
// come out as ONE pseudonym: two names for one directory would say there are two
// stores, which is the exact failure pseudonyms exist to prevent.
func TestMaskingTakesThePathOutOfTheCommandToo(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("jdoe"))
	no := false
	store := report.TrustStore{
		Runtime:              "curl",
		Instance:             `C:\Users\jdoe\tools\curl.exe`,
		StorePath:            `C:\Users\jdoe\certs\bundle.crt`,
		StoreForm:            report.StoreFile,
		Backend:              "openssl",
		TrustAnchorCount:     150,
		TrustsPresentedChain: &no,
		TrustFailure:         report.UnknownAuthority,
		SelectedBy:           []string{"PATH"},
		Fix: &report.Fix{
			Command:      `cat <certificate.pem> >> "C:\Users\jdoe\certs\bundle.crt"`,
			Placeholders: []string{"<certificate.pem>"},
		},
	}
	original := *store.Fix
	finding := report.Finding{
		Kind:       report.FindingTrustStore,
		Summary:    "curl does NOT trust the presented chain",
		Source:     report.SourceDetected,
		TrustStore: &store,
	}

	Options{Redaction: redaction}.maskFinding(&finding)
	masked := finding.TrustStore

	if strings.Contains(masked.Fix.Command, "jdoe") {
		t.Errorf("the account name survived in the command somebody pastes: %q", masked.Fix.Command)
	}
	if !strings.Contains(masked.Fix.Command, masked.StorePath) {
		t.Errorf("the store path and the same path inside the command came out as two different names: %q is not in %q",
			masked.StorePath, masked.Fix.Command)
	}
	// The closed-list half, checked in the other direction as everywhere else.
	if masked.TrustFailure != report.UnknownAuthority {
		t.Errorf("a word from a closed list was masked: %q", masked.TrustFailure)
	}
	if len(masked.Fix.Placeholders) != 1 || masked.Fix.Placeholders[0] != "<certificate.pem>" {
		t.Errorf("a placeholder was masked, and it names nobody: %v", masked.Fix.Placeholders)
	}
	// MASKING MUST NOT REACH BACK THROUGH THE POINTER. The finding is copied and
	// the Fix behind it is not, so an edit in place would rewrite the row the
	// core still holds - and the masked and unmasked reports would be one object.
	if store.Fix != nil && original.Command != `cat <certificate.pem> >> "C:\Users\jdoe\certs\bundle.crt"` {
		t.Error("masking edited the fix in place instead of copying it")
	}
}

// A NAME SPELLED LIKE A PLACEHOLDER IS MASKED AROUND IT, NEVER INSIDE IT -
// ADR114. Masking the placeholder made the fix name one its command no longer
// held, and the CLI refused to print the whole report - so the row is held to its
// own contract here, not only read.
func TestAPlaceholderSpelledLikeAMaskedNameStaysWhole(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("certificate.pem"), redact.Host("alias"))
	no := false
	store := report.TrustStore{
		Runtime:              "java",
		Instance:             "/srv/certificate.pem/jdk",
		Variant:              "jdk",
		StorePath:            "/srv/certificate.pem/jdk/lib/security/cacerts",
		StoreForm:            report.StoreFile,
		TrustAnchorCount:     150,
		TrustsPresentedChain: &no,
		TrustFailure:         report.UnknownAuthority,
		SelectedBy:           []string{},
		Fix: &report.Fix{
			Command: "'/srv/certificate.pem/jdk/bin/keytool' -importcert -keystore " +
				"'/srv/certificate.pem/jdk/lib/security/cacerts' -alias '<alias>' -file '<certificate.pem>'",
			Placeholders: []string{"<alias>", "<certificate.pem>"},
		},
	}
	finding := report.Finding{Kind: report.FindingTrustStore, Summary: "java", Source: report.SourceDetected, TrustStore: &store}

	Options{Redaction: redaction}.maskFinding(&finding)
	command := finding.TrustStore.Fix.Command
	if !strings.Contains(command, "'<alias>'") || !strings.Contains(command, "'<certificate.pem>'") {
		t.Errorf("a placeholder was masked: %q", command)
	}
	if strings.Contains(command, "/srv/certificate.pem/") {
		t.Errorf("the name survived between the placeholders: %q", command)
	}
	if broken := finding.Breach(); broken != "" {
		t.Errorf("the masked row breaks its contract: %s", broken)
	}
	// An empty placeholder is everywhere at once, and must not hold masking still.
	if got := maskBetween(redaction, "kept", []string{""}); got != "kept" {
		t.Errorf("an empty placeholder gave %q", got)
	}
}

// A row with nothing to fix must survive masking rather than panicking on a nil,
// and that is the common case: every green row in the matrix.
func TestMaskingARowWithNoCommandIsFine(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("jdoe"))
	trusts := true
	finding := report.Finding{
		Kind:    report.FindingTrustStore,
		Summary: "curl trusts the presented chain",
		Source:  report.SourceDetected,
		TrustStore: &report.TrustStore{
			Runtime: "curl", Instance: "/usr/bin/curl",
			StorePath: "/etc/ssl/certs/ca-certificates.crt", StoreForm: report.StoreFile,
			TrustAnchorCount: 150, TrustsPresentedChain: &trusts, SelectedBy: []string{},
		},
	}
	Options{Redaction: redaction}.maskFinding(&finding)
	if finding.TrustStore.Fix != nil {
		t.Error("masking invented a command")
	}
}

// TestMaskingTakesTheNamesAndLeavesTheFingerprint is the same rule one body
// over, and both halves are checked for the reason the test above states.
//
// THE FINGERPRINT IS THE HALF WORTH DEFENDING. A masked report that names an
// authority as local to this machine and withholds the one value identifying it
// is a report that makes a claim nobody can check - which is inviolable rule 21
// broken by the feature meant to protect privacy.
// THE FINGERPRINT ITSELF IS REGISTERED AS SENSITIVE, AND THAT IS THE WHOLE
// REASON THIS TEST CAN FAIL AT ALL.
//
// Written without it, the fingerprint contained nothing redaction had ever heard
// of, so putting the field through masking changed NOTHING and the assertion
// below passed either way. The mutation register caught precisely that and
// reported PRZEZYLA - the shape OBS56 records: a correct assertion whose fixture
// cannot tell the two states apart.
//
// The first repair was wrong too, and measured wrong rather than reasoned wrong:
// registering a substring of the fingerprint did nothing, because a sensitive
// name is compiled to a WHOLE WORD pattern - which is the same segment rule that
// stops "bob" masking half of "bobby". So the whole value is registered.
//
// A hexadecimal string is not a host name and that is not the point. What is
// registered is something redaction will rewrite wherever it meets it, so "this
// field was not put through it" becomes observable instead of accidental.
// Removing it would look like tidying and would silently disarm the entry again.
func TestMaskingTakesTheNamesAndLeavesTheFingerprint(t *testing.T) {
	const fingerprint = "6153a96f6c53d1a2"
	redaction := redact.New(redact.Everything, redact.Host("jdoe"), redact.Host(fingerprint))
	finding := report.Finding{
		Kind:    report.FindingSigningAuthority,
		Summary: `CN=jdoe corp CA signed this certificate`,
		Source:  report.SourceDetected,
		SigningAuthority: &report.SigningAuthority{
			Issuer:          "CN=jdoe corp CA",
			LeafFingerprint: fingerprint,
			HeldBy:          report.HeldBySomeStores,
			TrustingStores:  []string{`curl C:\Users\jdoe\tools\curl.exe`},
			RefusingStores:  []string{`java C:\Users\jdoe\jdk-25`},
			Caveat:          "TLS inspection looks exactly like this and so does an organisation's own authority",
		},
	}

	Options{Redaction: redaction}.maskFinding(&finding)
	body := finding.SigningAuthority

	if strings.Contains(body.Issuer, "jdoe") {
		t.Errorf("the name survived in the issuer, and a distinguished name is where a host name hides: %q", body.Issuer)
	}
	for _, named := range append(append([]string{}, body.TrustingStores...), body.RefusingStores...) {
		if strings.Contains(named, "jdoe") {
			t.Errorf("the name survived in a store list, and an instance is routinely a path: %q", named)
		}
	}
	if body.LeafFingerprint != fingerprint {
		t.Errorf("the fingerprint was masked to %q, and it is the evidence the claim travels with - "+
			"a report naming an authority and withholding the value identifying it accuses without proof",
			body.LeafFingerprint)
	}
	if body.HeldBy != report.HeldBySomeStores {
		t.Errorf("a value from a closed list was masked: %q", body.HeldBy)
	}
	if !strings.Contains(body.Caveat, "cannot") && !strings.Contains(body.Caveat, "looks exactly like this") {
		t.Errorf("the caveat did not survive, and it is how the heuristic is named as one: %q", body.Caveat)
	}
	if strings.Contains(finding.Summary, "jdoe") {
		t.Errorf("the name survived in the summary: %q", finding.Summary)
	}
}

// TestMaskingKeepsTheProductNameAndStillTakesTheIssuer is the third field split
// in this one body, and it is the one that would be got wrong by being tidy.
//
// THE PRODUCT NAME IS OURS AND THE ISSUER IS THEIRS, which is the whole rule.
// Masking the product would replace this program's own prose with a pseudonym
// for this program's own prose - and it would take the one sentence somebody
// pastes into a ticket, in the finding where being unable to say what was found
// makes the rest of the report pointless. The issuer is somebody else's text and
// is where a host name hides, so it goes.
//
// THE PRODUCT NAME IS REGISTERED AS SENSITIVE HERE ON PURPOSE, for the reason
// the test above records at length: a value redaction has never heard of comes
// out unchanged whether it was put through masking or not, so the assertion
// would pass in both states and prove nothing. OBS56.
func TestMaskingKeepsTheProductNameAndStillTakesTheIssuer(t *testing.T) {
	redaction := redact.New(redact.Everything, redact.Host("jdoe"), redact.Host("mitmproxy"))
	finding := report.Finding{
		Kind: report.FindingSigningAuthority,
		Summary: "CN=jdoe corp CA signed this certificate - and that issuer names mitmproxy, " +
			"a TLS inspection product, so this connection is being intercepted",
		Source: report.SourceDetected,
		SigningAuthority: &report.SigningAuthority{
			Issuer:          "CN=jdoe corp CA",
			LeafFingerprint: "aa:bb:cc",
			HeldBy:          report.HeldBySomeStores,
			TrustingStores:  []string{`curl C:\Users\jdoe\tools\curl.exe`},
			RefusingStores:  []string{`java C:\Users\jdoe\jdk-25`},
			Caveat:          "this name comes from a list this program carries",
			Inspection:      &report.Inspection{Product: "mitmproxy", MatchedAttribute: "CN"},
		},
	}

	Options{Redaction: redaction}.maskFinding(&finding)
	body := finding.SigningAuthority

	if strings.Contains(body.Issuer, "jdoe") {
		t.Errorf("the name survived in the issuer: %q", body.Issuer)
	}
	if body.Inspection == nil {
		t.Fatal("the inspection body did not survive masking at all")
	}
	if body.Inspection.Product != "mitmproxy" {
		t.Errorf("the product name was masked to %q - it came from our own list, names no host, account or "+
			"network, and is the answer somebody redacting a report still needs to send", body.Inspection.Product)
	}
	if body.Inspection.MatchedAttribute != "CN" {
		t.Errorf("the matched attribute was masked to %q, and it is one of two literals this program chose",
			body.Inspection.MatchedAttribute)
	}
}
