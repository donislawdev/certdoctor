package trust

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

func yes(v bool) *bool { return &v }

// A store that could not be read counts NO anchors - the contract refuses a row
// that counts what nothing could have counted, and this fixture obeys it rather
// than working around it.
func aStore(runtime, instance string, trusts *bool, why string) report.TrustStore {
	anchors := 150
	if trusts == nil {
		anchors = 0
	}
	store := report.TrustStore{
		Runtime:              runtime,
		Instance:             instance,
		StorePath:            `C:\bundle.crt`,
		StoreForm:            report.StoreFile,
		TrustAnchorCount:     anchors,
		TrustsPresentedChain: trusts,
		NotAssessed:          why,
		SelectedBy:           []string{},
		// The bundle ends with a line break, as every measured one does.
		FileEnd: report.FileEndLineBreak,
	}
	// A refusal has to say which way, and the fixture obeys the contract rather
	// than working around it - the same call the anchor count above got.
	if trusts != nil && !*trusts {
		store.TrustFailure = report.UnknownAuthority
	}
	return store
}

// unchecked is a git whose certificate check is switched off - ADR169.
func unchecked(instance string) report.TrustStore {
	store := aStore("git", instance, nil, "GIT_SSL_NO_VERIFY is set, so git accepts whatever certificate a server sends")
	store.VerificationOff = &report.VerificationOff{Setting: "GIT_SSL_NO_VERIFY"}
	return store
}

func chain() [][]byte { return [][]byte{{0x30, 0x01}} }

func whole() bool { return true }

// aLeaf is what L4 renders for the certificate the chain starts with. The issuer
// and the fingerprint are the two fields the signing authority row is built out
// of, and the contract refuses a row missing either.
func aLeaf() *report.Certificate {
	return &report.Certificate{
		Subject:           "CN=partner.test",
		Issuer:            "CN=an authority",
		FingerprintSHA256: "aa:bb:cc",
		DNSNames:          []string{"partner.test"},
	}
}

func leaf() *report.Certificate { return aLeaf() }

// aMachine is the little a remediation needs to know, with a home directory the
// bundle above is NOT inside - so a command comes out needing elevation, which
// is the ordinary case for a shared store.
func aMachine() Machine { return Machine{OS: "windows", Home: `C:\Users\jdoe`} }

// probesOf builds an Input whose only probe is for the one declared descriptor.
func probesOf(p Probe) Input {
	in := full()
	in.Probes = map[string]Probe{descriptors[0].ID: p}
	return in
}

// full is an Input with every port wired, so a test that removes ONE of them is
// testing that one rather than whichever happens to be checked first.
func full() Input {
	return Input{
		PresentedChain: chain,
		ChainComplete:  whole,
		PresentedLeaf:  leaf,
		OtherChains:    func() int { return 0 },
		Machine:        aMachine(),
		Probes:         map[string]Probe{"git": nil},
		Now:            func() time.Time { return time.Unix(1_770_000_000, 0).UTC() },
	}
}

func TestAMissingPortIsOurDefectAndSaysSo(t *testing.T) {
	cases := []struct {
		name   string
		remove func(*Input)
		says   string
	}{
		{"no chain port", func(in *Input) { in.PresentedChain = nil }, noChain},
		{"no completeness port", func(in *Input) { in.ChainComplete = nil }, noWhole},
		{"no leaf port", func(in *Input) { in.PresentedLeaf = nil }, noLeaf},
		{"no port for other chains", func(in *Input) { in.OtherChains = nil }, noOthers},
		{"no platform", func(in *Input) { in.Machine.OS = "" }, noOS},
		{"no probes", func(in *Input) { in.Probes = nil }, noProbes},
		// A missing port outranks a target without TLS - ADR100 part 3.
		{"no chain port, on a target without TLS", func(in *Input) {
			in.PresentedChain = nil
			in.Plaintext = true
		}, noChain},
	}
	// THE POSITIVE TWIN, AND IT IS HERE BECAUSE OF OBS56. Every case below asserts
	// that a missing port is refused, and a breach check that refused every input
	// would satisfy all of them. This asserts the complete Input is ACCEPTED, so
	// the day one of these ports stops being optional-to-omit rather than
	// required, something goes red.
	t.Run("every port wired", func(t *testing.T) {
		if broken := full().breach(); broken != "" {
			t.Errorf("an input with every port wired was refused: %q", broken)
		}
	})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := full()
			c.remove(&in)
			got := Ask(context.Background(), in)
			if got.Status != status.Unknown {
				t.Errorf("a missing port graded %s, and our own omission is never a fact about a machine", got.Status)
			}
			if got.Detail != c.says {
				t.Errorf("detail %q, want %q", got.Detail, c.says)
			}
			if got.Findings != nil {
				t.Error("a layer that could not look reported a list of findings")
			}
		})
	}
}

// An empty chain means L4 established nothing. That is not a store failing, and
// reporting it as one would accuse every runtime on the machine.
func TestNoPresentedChainIsNothingToJudge(t *testing.T) {
	in := full()
	in.PresentedChain = func() [][]byte { return nil }
	got := Ask(context.Background(), in)
	if got.Status != status.Unknown || got.Reason != status.ReasonNothingToCheck {
		t.Errorf("got %s / %s, want UNKNOWN / nothing_to_check", got.Status, got.Reason)
	}
	if !strings.Contains(got.Detail, "nothing for any store") {
		t.Errorf("detail does not say why: %q", got.Detail)
	}
	// ADR129: the chain is empty whenever nothing READ one, and measured with
	// probe S30 the server had presented two. The sentence claims only what is
	// known, that none reached this program.
	if strings.Contains(got.Detail, "presented no") || !strings.Contains(got.Detail, "reached this program") {
		t.Errorf("detail claims to know what the server presented: %q", got.Detail)
	}
}

// A runtime that is not installed sits OUTSIDE the matrix - docs/20 rule 1.
// Zero instances is a legitimate answer and never a failure.
func TestAProbeFindingNothingIsNotAFailure(t *testing.T) {
	got := Ask(context.Background(), probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return nil, nil
	}))
	if got.Status != status.Unknown || got.Reason != status.ReasonNothingToCheck {
		t.Errorf("got %s / %s, want UNKNOWN / nothing_to_check", got.Status, got.Reason)
	}
	if got.Detail != noneHere {
		t.Errorf("detail %q, want %q", got.Detail, noneHere)
	}
}

func TestOneProbeFailingDoesNotSinkTheLayer(t *testing.T) {
	got := Ask(context.Background(), probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return nil, errors.New("the config could not be read")
	}))
	if got.Status != status.Unknown {
		t.Errorf("got %s, want UNKNOWN - being unable to ask is not a verdict", got.Status)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("a probe that failed produced %d rows, and silence about it is forbidden", len(got.Findings))
	}
	body := got.Findings[0].TrustStore
	if body.TrustsPresentedChain != nil {
		t.Error("a probe that could not run still produced a verdict")
	}
	if !strings.Contains(body.NotAssessed, "could not read") && !strings.Contains(body.NotAssessed, "could not run") {
		t.Errorf("the row does not say why: %q", body.NotAssessed)
	}
	if body.SelectedBy == nil {
		t.Error("the row carries a nil selection list, which reads as a statement about us")
	}
	if breach := got.Findings[0].Breach(); breach != "" {
		t.Errorf("the layer produced a finding its own contract refuses: %s", breach)
	}
}

// TestAProbeThatFallsOverBecomesARowRatherThanKillingTheReport is the same rule
// as the one above, for the failure a probe does not get to return.
//
// L3 AND L4 HAVE HAD THIS SINCE ADR67 AND L5 DID NOT. Their attempts run under
// fanout.Over, which catches a panic and hands it back as an error; this layer
// called its probes in a plain loop, so a panic went straight past it to the
// recover in main. The exit code stayed inside the table - 1 RUNTIME - and the
// whole report went with it: every layer had finished, every store had been
// read, and nothing was printed. That is the exact inversion the orchestrator's
// own comment forbids, "a probe that cannot answer degrades, and it degrades
// ALONE".
//
// THE PROBES HERE ARE THE ONES MOST EXPOSED TO SOMEBODY ELSE'S BYTES. They parse
// PEM out of keytool, INI out of a gitconfig, and hand certificates from the
// wire to crypto/x509 - none of which this program wrote, and none of which
// promised us it would not panic.
func TestAProbeThatFallsOverBecomesARowRatherThanKillingTheReport(t *testing.T) {
	var got Result
	func() {
		defer func() {
			if cause := recover(); cause != nil {
				t.Fatalf("a probe that fell over took the whole layer with it: %v", cause)
			}
		}()
		got = Ask(context.Background(), probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
			panic("keytool printed a block crypto/x509 could not read")
		}))
	}()
	if got.Status != status.Unknown {
		t.Errorf("got %s, want UNKNOWN - a probe falling over is not a verdict about a store", got.Status)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("a probe that fell over produced %d rows, and silence about it is forbidden", len(got.Findings))
	}
	body := got.Findings[0].TrustStore
	if body.TrustsPresentedChain != nil {
		t.Error("a probe that fell over still produced a verdict about a store")
	}
	// The row has to name the failure rather than describing an empty store, and
	// it has to carry the cause: "git could not be asked" without the reason
	// sends a person to look at git.
	if !strings.Contains(body.NotAssessed, "could not run") {
		t.Errorf("the row does not say the probe could not run: %q", body.NotAssessed)
	}
	if !strings.Contains(body.NotAssessed, "crypto/x509") {
		t.Errorf("the row drops what actually went wrong: %q", body.NotAssessed)
	}
	if breach := got.Findings[0].Breach(); breach != "" {
		t.Errorf("the layer produced a finding its own contract refuses: %s", breach)
	}
}

// TestAMatrixJudgedOnOneOfSeveralChainsSaysWhichOne is B02 from ADR114,
// decided by the owner: the matrix judges the first address's chain, and when
// other addresses presented another one the sentence says so - but only a
// sentence that judged a chain.
func TestAMatrixJudgedOnOneOfSeveralChainsSaysWhichOne(t *testing.T) {
	const suffix = ", judged on the first address's chain, which 2 other address(es) did not present"
	cases := []struct {
		name   string
		stores []report.TrustStore
		others int
		says   string
		bare   bool
	}{
		{"some stores judged it", []report.TrustStore{aStore("git", "a", yes(true), ""), aStore("git", "b", yes(false), "")}, 2,
			"1 of 2 store(s) do not trust the presented chain" + suffix, false},
		{"every store trusts it", []report.TrustStore{aStore("git", "a", yes(true), "")}, 2,
			"all 1 store(s) found trust the presented chain" + suffix, false},
		{"no other address differed", []report.TrustStore{aStore("git", "a", yes(true), "")}, 0,
			"all 1 store(s) found trust the presented chain", true},
		{"no store could judge it", []report.TrustStore{aStore("git", "a", nil, "no permission")}, 2,
			"none of the 1 store(s) found could be assessed", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stores := c.stores
			in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) { return stores, nil })
			others := c.others
			in.OtherChains = func() int { return others }
			got := Ask(context.Background(), in)
			if got.Detail != c.says {
				t.Errorf("detail %q, want %q", got.Detail, c.says)
			}
			if c.bare && strings.Contains(got.Detail, "judged on") {
				t.Errorf("a sentence that judged no other chain names one: %q", got.Detail)
			}
		})
	}
	if got := judgedOnOneOf(Result{Detail: noneHere}, tally{}, 2); got.Detail != noneHere {
		t.Errorf("a layer that found no store names a chain it judged: %q", got.Detail)
	}
}

func TestTheVerdictCountsStoresRatherThanRuntimes(t *testing.T) {
	cases := []struct {
		name   string
		stores []report.TrustStore
		want   status.Status
		says   string
	}{
		{
			name:   "every store trusts it",
			stores: []report.TrustStore{aStore("git", "a", yes(true), ""), aStore("git", "b", yes(true), "")},
			want:   status.Pass,
			says:   "all 2 store(s)",
		},
		{
			// THE CASE THE WHOLE MATRIX EXISTS FOR: one instance trusts it and
			// another does not, on one machine.
			name:   "one of two does not",
			stores: []report.TrustStore{aStore("git", "a", yes(true), ""), aStore("git", "b", yes(false), "")},
			want:   status.Fail,
			says:   "1 of 2 store(s) do not trust",
		},
		{
			name:   "some trust it and one could not be read",
			stores: []report.TrustStore{aStore("git", "a", yes(true), ""), aStore("git", "b", nil, "no permission")},
			want:   status.Warn,
			says:   "could not be assessed",
		},
		{
			// Inviolable rule 15: unreadable is never FAIL.
			name:   "none could be read",
			stores: []report.TrustStore{aStore("git", "a", nil, "no permission")},
			want:   status.Unknown,
			says:   "none of the 1 store(s)",
		},
		{
			// D10: both numbers travel when both exist.
			name:   "distrust and unknown together",
			stores: []report.TrustStore{aStore("git", "a", yes(false), ""), aStore("git", "b", nil, "no permission")},
			want:   status.Fail,
			says:   "and 1 could not be assessed",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { requireVerdict(t, c.stores, c.want, c.says) })
	}
}

// A PROGRAM THAT CHECKS NO CERTIFICATE IS COUNTED APART - ADR169. Each case is
// the twin of one in the test above with such a program added, so a count that
// took it for a store, or forgot it, fails here.
func TestAProgramThatChecksNothingIsCountedApartFromTheStores(t *testing.T) {
	cases := []struct {
		name   string
		stores []report.TrustStore
		want   status.Status
		says   string
	}{
		{
			name:   "every store trusts it and a program checks nothing",
			stores: []report.TrustStore{aStore("git", "a", yes(true), ""), unchecked("b")},
			want:   status.Warn,
			says:   "all 1 store(s) found trust the presented chain, and certificate checking is switched off for 1 program(s)",
		},
		{
			name:   "one store does not and a program checks nothing",
			stores: []report.TrustStore{aStore("git", "a", yes(false), ""), unchecked("b")},
			want:   status.Fail,
			says:   "1 of 1 store(s) do not trust the presented chain, and certificate checking is switched off for 1 program(s)",
		},
		{
			name:   "none could be read and a program checks nothing",
			stores: []report.TrustStore{aStore("git", "a", nil, "no permission"), unchecked("b")},
			want:   status.Unknown,
			says:   "none of the 1 store(s) found could be assessed, and certificate checking is switched off for 1 program(s)",
		},
		{
			name:   "some trust it, one could not be read and a program checks nothing",
			stores: []report.TrustStore{aStore("git", "a", yes(true), ""), aStore("git", "b", nil, "no permission"), unchecked("c")},
			want:   status.Warn,
			says:   "1 of 2 store(s) trust the presented chain, and 1 could not be assessed, and certificate checking",
		},
		{
			name:   "only programs that check nothing",
			stores: []report.TrustStore{unchecked("a"), unchecked("b")},
			want:   status.Warn,
			says:   "certificate checking is switched off for 2 program(s), so no store was asked",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { requireVerdict(t, c.stores, c.want, c.says) })
	}
}

// requireVerdict asks the layer about stores and holds what it says to want and
// says, every store to a row of its own, and every row to the contract.
func requireVerdict(t *testing.T, stores []report.TrustStore, want status.Status, says string) {
	t.Helper()
	got := Ask(context.Background(), probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return stores, nil
	}))
	if got.Status != want {
		t.Errorf("graded %s, want %s - detail was %q", got.Status, want, got.Detail)
	}
	if !strings.Contains(got.Detail, says) {
		t.Errorf("detail %q does not mention %q", got.Detail, says)
	}
	// COUNTED BY KIND RATHER THAN BY LENGTH, because this layer now emits one
	// row that is not a store: the signing authority summary. Counting the
	// slice would make this assertion quietly become "one store more than there
	// are", which is an assertion about nothing.
	rows := 0
	for _, f := range got.Findings {
		if f.Kind == report.FindingTrustStore {
			rows++
		}
	}
	if rows != len(stores) {
		t.Errorf("%d stores went in and %d rows came out", len(stores), rows)
	}
	for _, f := range got.Findings {
		if breach := f.Breach(); breach != "" {
			t.Errorf("the layer produced a finding its own contract refuses: %s", breach)
		}
	}
}

// The summary is what a surface prints without knowing the kind, so all three
// states have to read as sentences rather than as a struct dump.
func TestTheSummarySaysWhichOfTheThreeStatesThisIs(t *testing.T) {
	cases := []struct {
		store report.TrustStore
		says  string
	}{
		{aStore("git", "a", yes(true), ""), "trusts the presented chain"},
		{aStore("git", "a", yes(false), ""), "does NOT trust"},
		{aStore("git", "a", nil, "no permission"), "could not be assessed"},
		{unchecked("a"), "git a checks no certificate: GIT_SSL_NO_VERIFY is set"},
	}
	for _, c := range cases {
		got := summaryOf(c.store)
		if !strings.Contains(got, c.says) {
			t.Errorf("summary %q does not contain %q", got, c.says)
		}
	}
}

// What the Go library could not read is not a key of the JSON, so the summary
// is the only way it reaches anybody - ADR128, decided by the owner - and a row
// that judges by another store's answer says it as that store does.
func TestTheSummaryOfATrustSaysWhatTheStoreHeldUnread(t *testing.T) {
	store := aStore("python", "/usr/bin/python3", yes(true), "")
	store.TrustAnchorCount, store.UnreadableCount = 127, 1
	const want = "python /usr/bin/python3 trusts the presented chain (127 anchors, and 1 certificate(s) in the store " +
		"the Go library could not read)"
	if got := summaryOf(store); got != want {
		t.Errorf("the summary of a trust beside a certificate Go could not read is %q", got)
	}
	deferring := trustedByTheStore(aStore("curl", "/usr/bin/curl", nil, "it judges by system-store"), store,
		"system-store ubuntu")
	if deferring.store.UnreadableCount != 1 || !strings.Contains(deferring.summary, "127 anchors, and 1 certificate(s)") {
		t.Errorf("the row judging by that store says %q and counts %d unread", deferring.summary,
			deferring.store.UnreadableCount)
	}
	store.UnreadableCount = 0
	if got := summaryOf(store); got != "python /usr/bin/python3 trusts the presented chain (127 anchors)" {
		t.Errorf("the summary of a store read whole is %q", got)
	}
}

// The detail of a refusal is not a key of the JSON, so the summary is the only
// way it reaches anybody - ADR112, decided by the owner.
func TestTheSummaryOfARefusalSaysWhatItWasAbout(t *testing.T) {
	store := aStore("python", "a", yes(false), "")
	store.TrustFailure = report.NonconformingCertificate
	store.RefusalDetail = "the intermediate CN=Bench has no authority key identifier"
	got := summaryOf(store)
	if !strings.HasPrefix(got, "python a does NOT trust the presented chain") || !strings.HasSuffix(got, " - "+store.RefusalDetail) {
		t.Errorf("the summary does not carry the refusal's detail after the verdict: %q", got)
	}
}

// TestTheMatrixIsSummarisedByOneRowSayingWhoSigned is the seam between the walk
// and the one place allowed to judge what the walk found.
//
// IT ASSERTS THE POSITION AS WELL AS THE PRESENCE. The summary is what makes the
// rows underneath it mean anything - who signed this, and how much of this
// machine has heard of them - so a reader meets it first or meets nine rows with
// nothing to hang them on.
func TestTheMatrixIsSummarisedByOneRowSayingWhoSigned(t *testing.T) {
	no, yesTrusts := false, true
	stores := []report.TrustStore{
		aStore("git", "/usr/bin/git", &yesTrusts, ""),
		aStore("curl", "/usr/bin/curl", &no, ""),
	}
	// Two rows over one path would be one opinion, so the fixture gives them
	// different files - which is what two runtimes with their own bundles are.
	stores[1].StorePath = `C:\other.crt`

	got := Ask(context.Background(), probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return stores, nil
	}))

	if len(got.Findings) == 0 {
		t.Fatal("no findings at all")
	}
	first := got.Findings[0]
	if first.Kind != report.FindingSigningAuthority {
		t.Fatalf("the first row is %q, and the summary of the matrix has to come before the matrix", first.Kind)
	}
	if first.SigningAuthority.HeldBy != report.HeldBySomeStores {
		t.Errorf("one store holds the signer and one does not, and the row says %q", first.SigningAuthority.HeldBy)
	}
	summaries := 0
	for _, finding := range got.Findings {
		if finding.Kind == report.FindingSigningAuthority {
			summaries++
		}
	}
	if summaries != 1 {
		t.Errorf("%d summary rows, and the question is about the machine so there is one", summaries)
	}
}

// TestTheCommandArrivesAfterTheWholeMatrixHasBeenWalked is ADR55 through the
// layer rather than through the generator, because the fact it needs - whether
// ANY store closed this chain - is not known until the last probe has answered.
//
// THE ORDER IS THE TEST. The refusing store is asked FIRST, so a layer attaching
// commands as it walks cannot know yet that the store after it will close the
// chain - and would answer "no command" for the row that has one.
func TestTheCommandArrivesAfterTheWholeMatrixHasBeenWalked(t *testing.T) {
	no, yesTrusts := false, true
	refused := aStore("curl", "/usr/bin/curl", &no, "")
	closed := aStore("git", "/usr/bin/git", &yesTrusts, "")
	closed.StorePath = `C:\other.crt`

	in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return []report.TrustStore{refused, closed}, nil
	})
	// The server did NOT send the issuer of its leaf, which is the state the
	// first arm of the gate refuses on its own.
	in.ChainComplete = func() bool { return false }

	got := Ask(context.Background(), in)
	var command *report.Fix
	for _, finding := range got.Findings {
		if finding.Kind == report.FindingTrustStore && finding.TrustStore.Runtime == "curl" {
			command = finding.TrustStore.Fix
		}
	}
	if command == nil {
		t.Error("no command for a store that refused a chain another store on this machine closed - " +
			"the measured middlebox case, where adding the certificate IS the repair")
	}

	// THE POSITIVE TWIN IS THE NEGATIVE ONE HERE: with nothing closing the
	// chain, the same incomplete chain must still produce no command at all.
	in = probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return []report.TrustStore{refused}, nil
	})
	in.ChainComplete = func() bool { return false }
	for _, finding := range Ask(context.Background(), in).Findings {
		if finding.Kind == report.FindingTrustStore && finding.TrustStore.Fix != nil {
			t.Errorf("a command was offered where nothing on this machine closed the chain: %q",
				finding.TrustStore.Fix.Command)
		}
	}
}

// TestARefusedCommandSaysWhyOnItsRow is inviolable rule 1 in the one place this
// program tells somebody to go and do something.
//
// "No command" is the ordinary answer and needs no sentence - ADR51, and on the
// owner's machine every row says it. "There IS a command for this and we will
// not write it" is a different fact, and a row that looked identical to the
// ordinary one would be a run that quietly did less than it could. ADR59.
func TestARefusedCommandSaysWhyOnItsRow(t *testing.T) {
	no := false
	refused := aStore("curl", "/usr/bin/curl", &no, "")
	refused.StorePath = `C:\certs\%USERNAME%\ca.crt`

	in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return []report.TrustStore{refused}, nil
	})

	var said string
	for _, finding := range Ask(context.Background(), in).Findings {
		if finding.Kind == report.FindingTrustStore {
			if finding.TrustStore.Fix != nil {
				t.Errorf("a command was written for a path this program cannot write safely: %q",
					finding.TrustStore.Fix.Command)
			}
			said = finding.Summary
		}
	}
	if !strings.Contains(said, "no command is offered") {
		t.Errorf("the row is silent about the command it did not write: %q", said)
	}

	// THE TWIN, AND WITHOUT IT THIS TEST IS SATISFIED BY A ROW THAT ALWAYS
	// APOLOGISES. An ordinary path gets its command and no explanation.
	ordinary := aStore("curl", "/usr/bin/curl", &no, "")
	in = probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return []report.TrustStore{ordinary}, nil
	})
	for _, finding := range Ask(context.Background(), in).Findings {
		if finding.Kind != report.FindingTrustStore {
			continue
		}
		if finding.TrustStore.Fix == nil {
			t.Fatal("an ordinary path got no command, so the case above proves nothing")
		}
		if strings.Contains(finding.Summary, "no command is offered") {
			t.Errorf("a row with a command still explains why it has none: %q", finding.Summary)
		}
	}
}

// TestEveryFamilyIsHandedTheLayersWholeRemainingTime is ADR118, which replaced
// the share of ADR70 part 1 - decided by the owner after OBS203.
//
// THE SHARE IS WHAT STARVED JAVA. Each family used to be handed what the layer
// had left divided by the families still to ask, and with seven of them Java -
// third in line - got about two seconds for seven keytool runs measured at about
// four and a half on the owner's machine. Four or five of its rows came back
// unassessed on a layer with most of its budget unspent. Running side by side,
// no family waits for another's turn, so none needs less than the whole.
//
// EACH PROBE WRITES ITS OWN VARIABLE, because they run at the same time and a
// shared slice would be the race this test is not about.
func TestEveryFamilyIsHandedTheLayersWholeRemainingTime(t *testing.T) {
	var first, second time.Time
	handedTo := func(deadline *time.Time) Probe {
		return func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
			given, set := ctx.Deadline()
			if !set {
				t.Error("a probe was handed a context with no deadline on a run that has one")
			}
			*deadline = given
			return nil, nil
		}
	}

	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{descriptors[0].ID: handedTo(&first), descriptors[1].ID: handedTo(&second)}

	layer := time.Now().Add(2 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), layer)
	defer cancel()
	Ask(ctx, in)

	if !first.Equal(layer) || !second.Equal(layer) {
		t.Errorf("the layer ends at %v and its families were handed %v and %v - a share rather than the whole",
			layer, first, second)
	}

	// THE CAP STILL BINDS. A family may have everything the layer has left and
	// no more than PerProbe of it, so a quarter of a second inside two seconds is
	// what both get.
	in.PerProbe = 250 * time.Millisecond
	Ask(ctx, in)
	for _, given := range []time.Time{first, second} {
		if !given.Before(layer.Add(-time.Second)) {
			t.Errorf("with a cap of %v a family was handed time until %v, and the layer ends at %v",
				in.PerProbe, given, layer)
		}
	}
}

// TestTheFamiliesAreAskedSideBySide is the other half of ADR118: the whole of
// the layer's time is only safe to hand every family because none waits for
// another.
//
// EACH PROBE WAITS FOR THE OTHER TO HAVE STARTED. Asked one after another, the
// first would wait for a family that is not asked until it gives up, so the
// layer would come back with a row saying it could not be asked.
func TestTheFamiliesAreAskedSideBySide(t *testing.T) {
	started := []chan struct{}{make(chan struct{}), make(chan struct{})}
	meeting := func(mine, other int) Probe {
		return func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
			close(started[mine])
			select {
			case <-started[other]:
				return nil, nil
			case <-ctx.Done():
				return nil, errors.New("the other family was not asked while this one was")
			}
		}
	}

	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{descriptors[0].ID: meeting(0, 1), descriptors[1].ID: meeting(1, 0)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, finding := range Ask(ctx, in).Findings {
		if finding.Kind == report.FindingTrustStore {
			t.Errorf("the families were asked one after another: %s", finding.Summary)
		}
	}
}

// TestTheRowsComeInDescriptorOrderWhicheverFamilyAnswersFirst is the promise
// fanout.Over exists to keep, through this layer: a family's rows sit at its
// descriptor's place however long its runtime took.
//
// THE FIRST FAMILY ANSWERS LAST. It waits until the second has finished, so a
// matrix assembled in the order answers arrived would put the second family's
// row on top - and two runs on one machine would print their rows differently.
func TestTheRowsComeInDescriptorOrderWhicheverFamilyAnswersFirst(t *testing.T) {
	no, yesTrusts := false, true
	early := aStore("git", "first", &yesTrusts, "")
	late := aStore("curl", "second", &no, "")
	late.StorePath = `C:\other.crt`

	secondDone := make(chan struct{})
	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{
		descriptors[0].ID: func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
			select {
			case <-secondDone:
			case <-ctx.Done():
			}
			return []report.TrustStore{early}, nil
		},
		descriptors[1].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			defer close(secondDone)
			return []report.TrustStore{late}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var order []string
	for _, finding := range Ask(ctx, in).Findings {
		if finding.Kind == report.FindingTrustStore {
			order = append(order, finding.TrustStore.Instance)
		}
	}
	if strings.Join(order, ",") != "first,second" {
		t.Errorf("the rows came out as %v, and the first family's row has to stay first", order)
	}
}

// TestAProbeFallingOverTakesOnlyItsOwnFamilyWithIt is ADR118 point 4.
//
// THE FAMILIES NOW RUN UNDER fanout.Over, AND ITS recover WOULD TAKE THE WHOLE
// LAYER. It hands a fall back as an error the layer reports for all its rows,
// because it cannot know what the fall reached. A probe's fall reaches one
// family, so askProbe has to catch it first - otherwise one runtime printing
// something crypto/x509 cannot read would blank the matrix for every other.
func TestAProbeFallingOverTakesOnlyItsOwnFamilyWithIt(t *testing.T) {
	yesTrusts := true
	in := full()
	in.Probes = map[string]Probe{
		descriptors[0].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			panic("keytool printed a block crypto/x509 could not read")
		},
		descriptors[1].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			return []report.TrustStore{aStore("git", "standing", &yesTrusts, "")}, nil
		},
	}

	got := Ask(context.Background(), in)
	if got.Reason == status.ReasonProbeError {
		t.Fatalf("one probe falling over took the whole layer with it: %s", got.Detail)
	}
	fell, stood := false, false
	for _, finding := range got.Findings {
		if finding.Kind != report.FindingTrustStore {
			continue
		}
		fell = fell || strings.Contains(finding.TrustStore.NotAssessed, "fell over")
		stood = stood || finding.TrustStore.Instance == "standing"
	}
	if !fell || !stood {
		t.Errorf("the family that fell over has its row: %v, the family beside it has its row: %v - want both", fell, stood)
	}
}

// TestAFamilyThatNeverAnswersIsLeftBehind is OBS262 at this layer: a probe
// that does not return when its time is up - a program start the system never
// came back from - takes its own family's row and nothing else.
//
// THE CANARY IS THE BOUND. A layer that waited for every family would come back
// only when the stuck probe gave up after ten seconds. This one comes back three
// seconds after its deadline, which is what makes the test take that long.
func TestAFamilyThatNeverAnswersIsLeftBehind(t *testing.T) {
	yesTrusts := true
	free := make(chan struct{})
	defer close(free)

	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{
		descriptors[0].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			select {
			case <-free:
			case <-time.After(10 * time.Second):
			}
			return nil, nil
		},
		descriptors[1].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
			return []report.TrustStore{aStore("git", "standing", &yesTrusts, "")}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	began := time.Now()
	got := Ask(ctx, in)
	if elapsed := time.Since(began); elapsed > 8*time.Second {
		t.Fatalf("the layer came back after %v - it waited for the family that never answered", elapsed)
	}
	left, stood := false, false
	for _, finding := range got.Findings {
		if finding.Kind != report.FindingTrustStore {
			continue
		}
		left = left || strings.Contains(finding.TrustStore.NotAssessed, "stopped waiting for it")
		stood = stood || finding.TrustStore.Instance == "standing"
	}
	if !left || !stood {
		t.Errorf("the family left behind has its row: %v, the family beside it has its row: %v - want both", left, stood)
	}
}

// TestOurOwnCodeFallingOverAroundAProbeIsTheLayersDefect is the error fanout.Over
// hands back, which askProbe never produces - R-1, the rule L3 and L4 follow.
//
// THE CLOCK IS THE ONE PIECE OF OUR OWN WIRING THE WALK CALLS OUTSIDE EVERY
// PROBE, so it is how this test reaches that path. What falls there has an
// unknown reach, so the layer says it could not finish rather than shipping the
// rows beside it.
func TestOurOwnCodeFallingOverAroundAProbeIsTheLayersDefect(t *testing.T) {
	in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) { return nil, nil })
	in.Now = func() time.Time { panic("the clock fell over") }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	var got Result
	func() {
		defer func() {
			if cause := recover(); cause != nil {
				t.Fatalf("our own code falling over took the report with it: %v", cause)
			}
		}()
		got = Ask(ctx, in)
	}()
	if got.Status != status.Unknown || got.Reason != status.ReasonProbeError {
		t.Errorf("our own code falling over came out as %s/%s, want UNKNOWN/probe_error", got.Status, got.Reason)
	}
	if !strings.Contains(got.Detail, "could not finish") || !strings.Contains(got.Detail, "the clock fell over") {
		t.Errorf("the sentence does not say the layer could not finish, and why: %q", got.Detail)
	}
	if got.Findings != nil {
		t.Errorf("a layer that could not finish shipped rows: %v", got.Findings)
	}
}

// TestASpentBudgetIsNotReportedAsAPermissionProblem is the half of R-5 that
// reaches the reader.
//
// access_denied means "certdoctor was not allowed to read this", which is an
// accusation about this machine's permissions. A layer whose budget ran out was
// not refused anything, and sending somebody to look at file permissions for our
// own arithmetic is the shape ADR58 removed from L1.
func TestASpentBudgetIsNotReportedAsAPermissionProblem(t *testing.T) {
	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{descriptors[0].ID: func(context.Context, [][]byte) ([]report.TrustStore, error) {
		t.Error("a probe ran on a budget that was already spent")
		return nil, nil
	}}

	spent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	got := Ask(spent, in)
	if got.Status != status.Unknown {
		t.Errorf("a layer that asked nothing answered %s", got.Status)
	}
	if got.Reason != status.ReasonTimeout {
		t.Errorf("the reason is %q, and nobody refused this program anything", got.Reason)
	}

	// THE TWIN, REPLACED 2026-09-03 BY THE ASSERTION IT SHOULD ALWAYS HAVE BEEN
	// - ADR80, owner's decision, because removing an assertion is a weakening.
	//
	// IT USED TO SAY access_denied HERE, AND IT DECIDED NOTHING. This layer
	// never reads the text of a probe's error, so the words "permission denied"
	// in the failure below were decoration: ANY error produced that answer, and
	// the comment above it claimed the test proved a store that really could not
	// be read still says so. That is OBS56's shape - a correct assertion over
	// data that settles nothing.
	//
	// What it asserts now is the fact this branch actually has: an error that is
	// not a timeout is NOT an accusation about permissions. The data decides it,
	// because a timeout in the same place produces the other answer - the half
	// above this one.
	refused := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return nil, errors.New("open cacerts: permission denied")
	})
	if got = Ask(context.Background(), refused); got.Reason != status.ReasonUndetermined {
		t.Errorf("a probe that failed without timing out came out as %q", got.Reason)
	}
	if got.Reason == status.ReasonAccessDenied {
		t.Error("nothing in this program may claim a permission was refused until a probe can recognise one")
	}
}

// TestABudgetSpentInsideAProbeIsATimeoutRatherThanAnUndeterminedAnswer is the
// half of R-5 that never worked, and it is the reason #1's own recipe was not
// enough.
//
// EVERY PROBE IN THIS TREE SWALLOWS ITS FAILURES INTO A ROW and returns no
// error - java, curl and git all end in "return stores, nil" - so the layer's
// old test, errors.Is on the probe's error, could not fire outside a test that
// wrote the error itself. The probe below does exactly what a real one does: it
// spends the budget, reports rows it could not assess, and returns nil.
func TestABudgetSpentInsideAProbeIsATimeoutRatherThanAnUndeterminedAnswer(t *testing.T) {
	spender := func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
		<-ctx.Done()
		return []report.TrustStore{{
			Runtime:     "git",
			Instance:    "one",
			StoreForm:   report.StoreSystem,
			NotAssessed: "the trust store could not be read: this was stopped before it answered",
			SelectedBy:  []string{},
		}}, nil
	}

	in := probesOf(spender)
	in.Now = time.Now
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	got := Ask(ctx, in)
	if got.Status != status.Unknown {
		t.Fatalf("a layer that assessed nothing answered %s", got.Status)
	}
	if got.Reason != status.ReasonTimeout {
		t.Errorf("a probe stopped by its own budget came out as %q, and our arithmetic is not an answer about this machine", got.Reason)
	}
}

// TestStoresThatAnsweredNothingAreNotAnAccusationAboutPermissions is OBS90
// written down as a test - ADR80.
//
// MEASURED 2026-09-03 IN AN ALPINE CONTAINER with git installed and no
// /etc/gitconfig, which is most Linux machines: the one row said, correctly,
// that git names no http.sslBackend so the bundle it reads is compiled into it,
// and the layer above turned that into "certdoctor was not allowed to read
// this". Nothing was refused, nothing timed out, and the reader was sent to
// look at file permissions.
func TestStoresThatAnsweredNothingAreNotAnAccusationAboutPermissions(t *testing.T) {
	silent := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		return []report.TrustStore{{
			Runtime:     "git",
			Instance:    "/usr/bin/git",
			StoreForm:   report.StoreSystem,
			NotAssessed: "git names no http.sslBackend, so it uses the one libcurl was built with",
			SelectedBy:  []string{},
		}}, nil
	})

	got := Ask(context.Background(), silent)
	if got.Status != status.Unknown {
		t.Fatalf("a layer that assessed nothing answered %s", got.Status)
	}
	if got.Reason != status.ReasonUndetermined {
		t.Errorf("the reason is %q, and nobody refused this program anything", got.Reason)
	}
}

// TestTheBudgetFallsBackTheSameWayEveryOtherOneInThisProgramDoes covers the two
// answers a layer with no deadline of its own can give - R-5, OBS62.
//
// ZERO AND UNLIMITED ARE OPPOSITE ANSWERS AND THE TRAP IS REAL. OBS62 was paid
// for once already in L1, where "no limit" answered zero and every call site read
// that as "no time left, do not ask" - so the run that switched both budgets off
// asked nothing at all.
func TestTheBudgetFallsBackTheSameWayEveryOtherOneInThisProgramDoes(t *testing.T) {
	asked := 0
	in := full()
	in.Now = time.Now
	in.Probes = map[string]Probe{descriptors[0].ID: func(ctx context.Context, _ [][]byte) ([]report.TrustStore, error) {
		asked++
		if _, set := ctx.Deadline(); set != (in.PerProbe > 0) {
			t.Errorf("with PerProbe=%v the probe got a deadline=%v", in.PerProbe, set)
		}
		return nil, nil
	}}

	// No layer deadline and no cap of its own: nothing limits this probe, and it
	// still has to be ASKED.
	Ask(context.Background(), in)

	// No layer deadline and a cap of its own: the cap is the whole answer.
	in.PerProbe = 3 * time.Second
	Ask(context.Background(), in)

	if asked != 2 {
		t.Errorf("%d probe(s) ran across both fallbacks, want 2", asked)
	}
}

// TestAMissingClockIsOurOmissionAndReadsAsOurs covers the port added with R-5.
//
// A forgotten port has to read as our own gap rather than as a machine with no
// runtimes on it - the same rule every other port in this layer follows.
func TestAMissingClockIsOurOmissionAndReadsAsOurs(t *testing.T) {
	in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		t.Error("a probe ran on a layer that has no clock")
		return nil, nil
	})
	in.Now = nil

	got := Ask(context.Background(), in)
	if got.Status != status.Unknown || got.Reason != status.ReasonProbeError {
		t.Errorf("a missing clock produced %s/%s, want unknown/probe_error", got.Status, got.Reason)
	}
	if !strings.Contains(got.Detail, "clock") {
		t.Errorf("the sentence does not name the missing port: %q", got.Detail)
	}
}

// TestATargetWithoutTLSAsksNoStore is the L5 half of ADR100.
//
// On an http:// target L4 is never asked for a handshake, so the chain is
// empty - and the old sentence for an empty chain, "the server presented no
// certificate", says a server was asked. This one names the scheme instead.
//
// THE CONTROL RUN COMES FIRST for the reason it does one layer down: a count of
// zero proves nothing about a probe the walk would never have reached anyway.
func TestATargetWithoutTLSAsksNoStore(t *testing.T) {
	asked := 0
	in := probesOf(func(context.Context, [][]byte) ([]report.TrustStore, error) {
		asked++
		return nil, nil
	})
	Ask(context.Background(), in)
	if asked == 0 {
		t.Fatal("the control run asked no probe, so a count of zero below would prove nothing")
	}
	asked = 0

	in.Plaintext = true
	got := Ask(context.Background(), in)
	if got.Status != status.Unknown || got.Reason != status.ReasonNothingToCheck {
		t.Errorf("a target without TLS came back as %s/%s, want UNKNOWN/nothing_to_check", got.Status, got.Reason)
	}
	if got.Detail != plaintextTarget {
		t.Errorf("the sentence is %q, and it must not say a server was asked", got.Detail)
	}
	if asked != 0 {
		t.Errorf("%d probe(s) were asked about a target that does not use TLS", asked)
	}
	if got.Findings != nil {
		t.Errorf("a layer that did not look reported findings: %v", got.Findings)
	}
}
