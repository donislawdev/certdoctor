package render

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The rows of one runtime that say the same thing, under one heading - ADR160.

// unknownSigner is the reason a store refuses a chain signed by nobody it holds.
const unknownSigner = " - the store holds no certificate that signed what the server sent"

// javaStore is one Java store refusing the chain, with the command a Java store
// on Windows gets: the same elevation, placeholders and caveat for every one of
// them, and its own paths in the command.
func javaStore(home string, anchors int) report.Finding {
	no := false
	return report.Finding{
		Kind:    report.FindingTrustStore,
		Summary: fmt.Sprintf("java %s does NOT trust the presented chain (%d anchors)%s", home, anchors, unknownSigner),
		Source:  report.SourceDetected,
		TrustStore: &report.TrustStore{
			Runtime:              "java",
			Instance:             home,
			StorePath:            home + `\lib\security\cacerts`,
			StoreForm:            report.StoreFile,
			TrustAnchorCount:     anchors,
			TrustsPresentedChain: &no,
			TrustFailure:         report.UnknownAuthority,
			SelectedBy:           []string{},
			Fix: &report.Fix{
				Command: `"` + home + `\bin\keytool" -importcert -trustcacerts -keystore "` + home +
					`\lib\security\cacerts" -storepass changeit -alias "<alias>" -file "<certificate.pem>"`,
				Placeholders:      []string{"<alias>", "<certificate.pem>"},
				RequiresElevation: true,
				Elevation:         "this store is outside this account's own files, so it belongs to every account on the machine",
				Caveat:            "installing a newer build of this runtime brings its own store and does not carry this certificate across",
			},
		},
	}
}

// gitStore is one git binary refusing the chain. The two binaries of one
// install read one bundle, so their command is the same line - measured on the
// development machine 2026-12-02.
func gitStore(binary string) report.Finding {
	no := false
	bundle := `C:\Program Files\Git\ucrt64\etc\ssl\certs\ca-bundle.crt`
	return report.Finding{
		Kind:    report.FindingTrustStore,
		Summary: "git " + binary + " does NOT trust the presented chain (120 anchors)" + unknownSigner,
		Source:  report.SourceDetected,
		TrustStore: &report.TrustStore{
			Runtime:              "git",
			Instance:             binary,
			StorePath:            bundle,
			StoreForm:            report.StoreFile,
			TrustAnchorCount:     120,
			TrustsPresentedChain: &no,
			TrustFailure:         report.UnknownAuthority,
			SelectedBy:           []string{},
			Fix: &report.Fix{
				Command:           `cmd /c copy /b "` + bundle + `"+"<certificate.pem>" "` + bundle + `"`,
				Placeholders:      []string{"<certificate.pem>"},
				RequiresElevation: true,
				Elevation:         "this store is outside this account's own files, so it belongs to every account on the machine",
			},
		},
	}
}

// trustingStore is a store that trusts the chain and has nothing to repair.
func trustingStore(runtime, instance string, anchors int) report.Finding {
	yes := true
	return report.Finding{
		Kind:    report.FindingTrustStore,
		Summary: fmt.Sprintf("%s %s trusts the presented chain (%d anchors)", runtime, instance, anchors),
		Source:  report.SourceDetected,
		TrustStore: &report.TrustStore{
			Runtime:              runtime,
			Instance:             instance,
			StorePath:            instance + `\cacerts`,
			StoreForm:            report.StoreFile,
			TrustAnchorCount:     anchors,
			TrustsPresentedChain: &yes,
			SelectedBy:           []string{},
		},
	}
}

var javaHomes = []string{
	`C:\Program Files\Java\jre1.8.0_503`,
	`C:\Program Files (x86)\Java\jre1.8.0_501`,
	`C:\Program Files\OpenJDK\jdk-25`,
}

// groupedSectionAsText is the trust matrix of three Java stores refusing one
// chain and the two git binaries of one install, as a person sees it - pinned
// for the reason trustSectionAsText is.
//
// READ IT FOR THE RULES. One heading per runtime says what every store under it
// says. The elevation stands before the first command. Every Java store has its
// own command on a line of its own, one step further in, and run past the page
// whole. The git binaries share one command, printed once after them. What the
// commands share - the placeholders and the note - is said once.
const groupedSectionAsText = `  ! WARN     L5  Trust matrix     access_denied  one of the configured resolvers could not be read
      each of 3 java stores does NOT trust the presented chain - the store holds no certificate that
        signed what the server sent  detected
        needs elevated rights: this store is outside this account's own files, so it belongs to
                               every account on the machine
        C:\Program Files\Java\jre1.8.0_503 (112 anchors)
          run: "C:\Program Files\Java\jre1.8.0_503\bin\keytool" -importcert -trustcacerts -keystore "C:\Program Files\Java\jre1.8.0_503\lib\security\cacerts" -storepass changeit -alias "<alias>" -file "<certificate.pem>"
        C:\Program Files (x86)\Java\jre1.8.0_501 (113 anchors)
          run: "C:\Program Files (x86)\Java\jre1.8.0_501\bin\keytool" -importcert -trustcacerts -keystore "C:\Program Files (x86)\Java\jre1.8.0_501\lib\security\cacerts" -storepass changeit -alias "<alias>" -file "<certificate.pem>"
        C:\Program Files\OpenJDK\jdk-25 (114 anchors)
          run: "C:\Program Files\OpenJDK\jdk-25\bin\keytool" -importcert -trustcacerts -keystore "C:\Program Files\OpenJDK\jdk-25\lib\security\cacerts" -storepass changeit -alias "<alias>" -file "<certificate.pem>"
        replace first: <alias>, <certificate.pem>
        note: installing a newer build of this runtime brings its own store and does not carry this
              certificate across
      each of 2 git stores does NOT trust the presented chain - the store holds no certificate that
        signed what the server sent  detected
        needs elevated rights: this store is outside this account's own files, so it belongs to
                               every account on the machine
        C:\Program Files\Git\ucrt64\bin\git.exe (120 anchors)
        C:\Program Files\Git\cmd\git.exe (120 anchors)
        run: cmd /c copy /b "C:\Program Files\Git\ucrt64\etc\ssl\certs\ca-bundle.crt"+"<certificate.pem>" "C:\Program Files\Git\ucrt64\etc\ssl\certs\ca-bundle.crt"
        replace first: <certificate.pem>
`

// groupedStores is the five rows groupedSectionAsText is made of.
func groupedStores() []report.Finding {
	return []report.Finding{
		javaStore(javaHomes[0], 112), javaStore(javaHomes[1], 113), javaStore(javaHomes[2], 114),
		gitStore(`C:\Program Files\Git\ucrt64\bin\git.exe`), gitStore(`C:\Program Files\Git\cmd\git.exe`),
	}
}

// trustSection is the trust matrix of a page, from its row to the notes.
func trustSection(t *testing.T, page string) string {
	t.Helper()
	start := strings.Index(page, "  ! WARN     L5")
	end := strings.Index(page, "\nNOTES")
	if start < 0 || end < start {
		t.Fatalf("the page has no trust matrix where it should:\n%s", page)
	}
	return page[start:end]
}

// TestTheStoresOfOneRuntimeThatSayTheSameThingStandUnderOneHeading pins the
// grouped trust matrix on the terminal.
func TestTheStoresOfOneRuntimeThatSayTheSameThingStandUnderOneHeading(t *testing.T) {
	if got := trustSection(t, pageWith(t, groupedStores()...)); got != groupedSectionAsText {
		t.Errorf("the grouped trust matrix changed.\n--- got ---\n%s\n--- want ---\n%s", got, groupedSectionAsText)
	}
}

// peoplePages renders a report on the three pages for people.
func peoplePages(t *testing.T, r report.Report) map[string]string {
	t.Helper()
	pages := map[string]string{}
	for _, one := range surfaces() {
		if one.name == "json" {
			continue
		}
		rendered, err := one.render(r)
		if err != nil {
			t.Fatalf("the %s page refused to render: %v", one.name, err)
		}
		pages[one.name] = rendered
	}
	return pages
}

// reportWith is the page fixture with the trust matrix holding findings.
func reportWith(findings ...report.Finding) report.Report {
	r := everyStatusReport()
	for i := range r.Layers {
		if r.Layers[i].ID == layer.TrustMatrix {
			r.Layers[i].Findings = findings
		}
	}
	return r
}

// TestEveryStoreOfAGroupReachesEveryPage is rule 12 for the grouping: every
// store's name, count and command is on the terminal, in markdown and in html,
// and what the stores share is said once on each.
func TestEveryStoreOfAGroupReachesEveryPage(t *testing.T) {
	rows := groupedStores()
	for name, page := range peoplePages(t, reportWith(rows...)) {
		for _, want := range []string{
			"each of 3 java stores does NOT trust the presented chain" + unknownSigner,
			"each of 2 git stores does NOT trust the presented chain" + unknownSigner,
		} {
			if !containsEscaped(page, want) {
				t.Errorf("%s: no heading %q", name, want)
			}
		}
		for _, row := range rows {
			if !containsEscaped(page, row.TrustStore.Instance) {
				t.Errorf("%s: the store %s is not named", name, row.TrustStore.Instance)
			}
			if !containsEscaped(page, row.TrustStore.Fix.Command) {
				t.Errorf("%s: the command for %s is missing", name, row.TrustStore.Instance)
			}
			if containsEscaped(page, row.Summary) {
				t.Errorf("%s: the row %q still stands on its own beside its heading", name, row.Summary)
			}
		}
		for _, count := range []string{"112 anchors", "113 anchors", "114 anchors", "120 anchors"} {
			if !strings.Contains(page, count) {
				t.Errorf("%s: the count %q is missing", name, count)
			}
		}
		if got := strings.Count(page, "installing a newer build"); got != 1 {
			t.Errorf("%s: the note the Java commands share is said %d time(s), want once", name, got)
		}
		if got := strings.Count(page, "needs elevated rights"); got != 2 {
			t.Errorf("%s: the elevation is said %d time(s), want once per group", name, got)
		}
		if got := strings.Count(page, "cmd /c copy /b"); got != 1 {
			t.Errorf("%s: the one command both git binaries share is printed %d time(s), want once", name, got)
		}
	}
}

// TestOnlyRowsThatShareEverythingButTheirCommandAreGrouped holds the cases
// where rows stand on their own: anything said around the command differs, the
// answer or its reason differs, the rows are not neighbours, a row's brackets
// say more than its count, or the row is alone.
func TestOnlyRowsThatShareEverythingButTheirCommandAreGrouped(t *testing.T) {
	otherCaveat := javaStore(javaHomes[1], 113)
	otherCaveat.TrustStore.Fix.Caveat = "a different limit"
	noCommand := javaStore(javaHomes[1], 113)
	noCommand.TrustStore.Fix = nil
	unreadable := trustingStore("java", javaHomes[1], 113)
	unreadable.Summary = strings.Replace(unreadable.Summary, "113 anchors",
		"113 anchors, and 1 certificate(s) in the store the Go library could not read", 1)
	otherReason := javaStore(javaHomes[1], 113)
	otherReason.Summary = strings.Replace(otherReason.Summary, unknownSigner, " - a certificate in the path is past its validity", 1)

	cases := map[string][]report.Finding{
		"a different note beside the command": {javaStore(javaHomes[0], 112), otherCaveat},
		"one command and none":                {javaStore(javaHomes[0], 112), noCommand},
		"a different reason":                  {javaStore(javaHomes[0], 112), otherReason},
		"a trust and a refusal":               {javaStore(javaHomes[0], 112), trustingStore("java", javaHomes[1], 113)},
		"not neighbours":                      {javaStore(javaHomes[0], 112), gitStore(`C:\git.exe`), javaStore(javaHomes[1], 113)},
		"brackets saying more":                {trustingStore("java", javaHomes[0], 112), unreadable},
		"one store alone":                     {javaStore(javaHomes[0], 112)},
	}
	for name, rows := range cases {
		for page, rendered := range peoplePages(t, reportWith(rows...)) {
			if strings.Contains(rendered, "each of") {
				t.Errorf("%s, %s: rows that differ were set under one heading", name, page)
			}
			for _, row := range rows {
				if !containsEscaped(rendered, row.Summary) {
					t.Errorf("%s, %s: the row %q lost its own sentence", name, page, row.Summary)
				}
			}
		}
	}
}

// TestAReportWrittenAgainIsGroupedAsTheRunWas is the reason the grouping cuts
// the sentence rather than reading a field beside it - ADR160. The window saves
// a page by handing --json to --from, so a page made from the document has to
// be the page the run printed, byte for byte, even for a row whose sentence was
// built from a count the document does not carry.
//
// THE RUN IS A REAL ONE WITH WHAT ONLY A RUN HOLDS PUT BACK: the saved report
// against example.com, with the node store's count of certificates the Go
// library could not read restored beside the sentence that names it - the
// case measured on the development machine 2026-12-02.
func TestAReportWrittenAgainIsGroupedAsTheRunWas(t *testing.T) {
	run, err := Decode(savedDocuments(t)["example-com.json"])
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	for i := range run.Layers {
		for j := range run.Layers[i].Findings {
			store := run.Layers[i].Findings[j].TrustStore
			if store == nil || store.Runtime != "node" || store.TrustsPresentedChain == nil || !*store.TrustsPresentedChain {
				continue
			}
			store.UnreadableCount = 1
			run.Layers[i].Findings[j].Summary = report.StoreOpening(*store, report.StoreAnchors(store.TrustAnchorCount)+
				", and 1 certificate(s) in the store the Go library could not read")
			restored = true
		}
	}
	if !restored {
		t.Fatal("the saved report has no node store that trusts the chain, so this no longer tests anything")
	}

	document, err := Encode(run)
	if err != nil {
		t.Fatalf("the run could not be written as a document: %v", err)
	}
	again, err := Decode(document)
	if err != nil {
		t.Fatalf("the document could not be read back: %v", err)
	}
	ran, written := peoplePages(t, run), peoplePages(t, again)
	for name, page := range ran {
		if !strings.Contains(page, "java stores trusts the presented chain") {
			t.Errorf("%s: the run did not group the Java stores that trust", name)
		}
		if !strings.Contains(page, "could not read") {
			t.Errorf("%s: the node store's own sentence is gone", name)
		}
		if page != written[name] {
			t.Errorf("%s: the page written again from the document is not the page of the run", name)
		}
	}
}

// TestASavedReportIsGroupedFromItsDocumentAlone reads a document certdoctor
// wrote against a real site - the window's fixture - and groups its Java
// stores, which is what the window's Save report gets.
func TestASavedReportIsGroupedFromItsDocumentAlone(t *testing.T) {
	saved, err := Decode(savedDocuments(t)["untrusted-root.json"])
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	if err := (Terminal{}).Render(&page, saved); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), "java stores does NOT trust the presented chain") {
		t.Errorf("the Java stores of the saved report were not grouped:\n%s", page.String())
	}
}
