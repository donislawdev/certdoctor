package trust

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The rows the node probe writes for npm - ADR173. Each is checked against the
// contract before a test reads it, so no case below passes on a row the report
// would refuse.

const (
	npmCmd  = `C:\Program Files\nodejs\npm.cmd`
	nodeExe = `C:\Program Files\nodejs\node.exe`
)

// anNpmWithACAFile is an npm given a list of its own by cafile.
func anNpmWithACAFile(t *testing.T) report.TrustStore {
	t.Helper()
	s := aRefusedStore(report.RuntimeNpm, npmCmd, `C:\Users\jdoe\certs\corporate.pem`)
	s.SelectedBy = []string{"PATH", "cafile"}
	return checked(t, s)
}

// anNpmWithAnInlineList is the same npm with its list written into .npmrc as ca.
func anNpmWithAnInlineList(t *testing.T) report.TrustStore {
	t.Helper()
	s := aRefusedStore(report.RuntimeNpm, npmCmd, `C:\Users\jdoe\.npmrc`)
	s.SelectedBy = []string{"PATH", "ca"}
	return checked(t, s)
}

// anNpmOnItsNode points at the node row - the shape of an npm told nothing.
func anNpmOnItsNode(t *testing.T) report.TrustStore {
	t.Helper()
	return checked(t, report.TrustStore{Runtime: report.RuntimeNpm, Instance: npmCmd, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin, DefersTo: &report.StoreRef{Runtime: report.RuntimeNode, Instance: nodeExe},
		NotAssessed: "it judges by node " + nodeExe})
}

func checked(t *testing.T, s report.TrustStore) report.TrustStore {
	t.Helper()
	if broken := (report.Finding{Kind: report.FindingTrustStore, Summary: "one row", Source: report.SourceDetected,
		TrustStore: &s}).Breach(); broken != "" {
		t.Fatalf("the row breaks the contract: %s", broken)
	}
	return s
}

// A FILE cafile NAMES TAKES THE CERTIFICATE, because npm reads it whole each
// time it starts - S43.
func TestAnNpmWithACAFileIsToldToAddToIt(t *testing.T) {
	fix, withheld := fixFor(anNpmWithACAFile(t), true, false, aMachine())
	if fix == nil {
		t.Fatalf("no command for the file cafile names: %q", withheld)
	}
	if !strings.Contains(fix.Command, `C:\Users\jdoe\certs\corporate.pem`) {
		t.Errorf("the command %q does not add to the file npm reads", fix.Command)
	}
	if !strings.Contains(fix.Caveat, "npm reads this file each time it starts") {
		t.Errorf("the caveat %q does not say when the change reaches npm", fix.Caveat)
	}
}

// A LIST WRITTEN AS ca GETS NO COMMAND, and says why - a certificate file
// appended to .npmrc would not be read as one.
func TestAnNpmWithAnInlineListGetsNoCommand(t *testing.T) {
	fix, withheld := fixFor(anNpmWithAnInlineList(t), true, false, aMachine())
	if fix != nil {
		t.Fatalf("a command %q edits .npmrc as if it were a certificate file", fix.Command)
	}
	if withheld != npmInlineList {
		t.Errorf("the row says %q, want the sentence about ca", withheld)
	}
	// The canary: the same row with its list from cafile does get one, so the
	// test above is not passing on a fixer that offers npm nothing.
	if fix, _ := fixFor(anNpmWithACAFile(t), true, false, aMachine()); fix == nil {
		t.Error("the canary failed: an npm with a cafile got no command either")
	}
}

// AN npm POINTING AT ITS NODE TAKES THE NODE ROW'S COMMAND, written there once,
// and one that judged its node's lists itself gets the node's commands.
func TestAnNpmOnItsNodesListTakesTheNodesCommand(t *testing.T) {
	pointing := anNpmOnItsNode(t)
	no := false
	pointing.TrustsPresentedChain, pointing.TrustFailure, pointing.NotAssessed = &no, report.UnknownAuthority, ""
	if fix, withheld := fixFor(pointing, true, false, aMachine()); fix != nil || withheld != "" {
		t.Errorf("an npm pointing at its node got %+v, %q - its command is the node row's", fix, withheld)
	}
	judged := pointing
	judged.DefersTo = nil
	judged = checked(t, judged)
	fix, withheld := fixFor(judged, true, false, aMachine())
	if fix == nil {
		t.Fatalf("an npm judging its node's lists got no command: %q", withheld)
	}
	if !strings.Contains(fix.Command, "NODE_EXTRA_CA_CERTS") {
		t.Errorf("the command %q is not one that reaches the node npm runs on", fix.Command)
	}
}

// THE npm ROW TAKES ITS NODE'S ANSWER AND NAMES IT - the deferral the contract
// allows npm alone, settled as every other.
func TestAnNpmRowTakesTheAnswerOfItsNode(t *testing.T) {
	node := aNodeStore()
	settled := settleDeferred([]row{{store: node}, {store: anNpmOnItsNode(t)}}, false)[1]
	if !answered(&settled.store, false) || settled.store.TrustFailure != report.UnknownAuthority {
		t.Fatalf("the npm row did not take its node's refusal: %+v", settled.store)
	}
	if !strings.Contains(settled.summary, "it judges by node "+nodeExe) {
		t.Errorf("the npm row does not name the node whose command it points at: %q", settled.summary)
	}
	checked(t, settled.store)
}

// A FILE cafile NAMES THAT ENDS MID-LINE GETS NO COMMAND, as every file a
// certificate is appended to - the first line of it would join the last line
// of the file.
func TestAnNpmCAFileEndingMidLineGetsNoCommand(t *testing.T) {
	store := anNpmWithACAFile(t)
	store.FileEnd = report.FileEndMidLine
	if fix, withheld := fixFor(checked(t, store), true, false, aMachine()); fix != nil || withheld != endsMidLine {
		t.Errorf("got %+v and %q, want no command and %q", fix, withheld, endsMidLine)
	}
}
