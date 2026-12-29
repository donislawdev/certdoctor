package flow

import (
	"bytes"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/request"
)

// repaired is the example report with one more store trusting the server, as
// a run after one of its commands would give it.
func repaired(t *testing.T) []byte {
	t.Helper()
	b := report(t)
	no, yes := []byte(`"trusts_presented_chain": false`), []byte(`"trusts_presented_chain": true`)
	if !bytes.Contains(b, no) {
		t.Fatal("no store of the example report says no, so none can be repaired")
	}
	return bytes.Replace(b, no, yes, 1)
}

// TestARunIsComparedWithTheOneBeforeItOfTheSameRequest walks a repair the way
// a person does: a report, a command run elsewhere, Run again - and the runs
// in between that made no report, which are not what the next one is compared
// with. Another address or another option is another question, so its report
// is compared with nothing.
func TestARunIsComparedWithTheOneBeforeItOfTheSameRequest(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 32, 0, 0, time.UTC)
	f := New(version)
	if f.Changes() != nil {
		t.Error("there is something to compare before any run")
	}
	ask := request.Request{Address: "https://example.com", Typed: map[string]string{"timeout": "60"}}
	end := func(run Run, out []byte) *document.Changes {
		t.Helper()
		if !f.Finish(run.ID, child.Process{Out: out, Code: 4}) || f.Phase() != Reported {
			t.Fatalf("the run did not end as a report: phase %d", f.Phase())
		}
		return f.Changes()
	}
	if c := end(f.Begin(ask, start), report(t)); c != nil {
		t.Fatalf("the first report is compared with %v", c.Then)
	}

	// Cancelled, then stopped by a trouble: neither made a report.
	f.Again(start.Add(time.Minute))
	f.Cancel()
	broken := f.Again(start.Add(2 * time.Minute))
	if !f.Finish(broken.ID, child.Process{Code: 1}) || f.Phase() != Troubled || f.Changes() != nil {
		t.Fatalf("a run that broke is on %d and is compared", f.Phase())
	}

	second := start.Add(9 * time.Minute)
	c := end(f.Again(second), repaired(t))
	if c == nil || !c.Then.Equal(start) || !c.Now.Equal(second) || c.Gained() != 1 || c.Count() != 1 {
		t.Fatalf("after the repair: %+v", c)
	}
	third := second.Add(time.Minute)
	if c = end(f.Again(third), repaired(t)); c == nil || !c.Then.Equal(second) || c.Count() != 0 {
		t.Fatalf("run once more: %+v", c)
	}

	other := ask
	other.Address = "https://example.org"
	option := ask
	option.Typed = map[string]string{"timeout": "30"}
	for label, r := range map[string]request.Request{"another address": other, "another option": option} {
		if c := end(f.Begin(r, third), report(t)); c != nil {
			t.Errorf("%s is compared with the run at %v", label, c.Then)
		}
		// So the next one of the loop follows a report of ask again.
		end(f.Begin(ask, third), report(t))
	}
	f.Back()
	if f.Changes() != nil {
		t.Error("the start screen has something to compare")
	}
}

// TestTheHintAboutSetxIsForARunThatMayNotHaveSeenIt - a run given the account's
// variables as they are now has seen what the command did, so the window says
// nothing about how to check it. What an export command did no window can see.
func TestTheHintAboutSetxIsForARunThatMayNotHaveSeenIt(t *testing.T) {
	for _, c := range []struct {
		command string
		old     bool
		want    document.VariableCommand
	}{
		{"setx NODE_USE_SYSTEM_CA 1", false, document.NoVariable},
		{"setx NODE_USE_SYSTEM_CA 1", true, document.ForAccount},
		{"export NODE_USE_SYSTEM_CA=1", false, document.ForShell},
	} {
		r := document.Report{Layers: []document.Layer{{ID: "L5", Stores: []document.Store{
			{Runtime: "node", Instance: "/usr/bin/node", Trust: document.TrustNo, Command: c.command}}}}}
		f := &Flow{phase: Reported, outcome: Outcome{Report: r, OldVariables: c.old}, before: &finished{report: r}}
		if got := f.Changes().Variable; got != c.want {
			t.Errorf("%s, a run with an old value %v: the hint is %d, want %d", c.command, c.old, got, c.want)
		}
	}
	if o := judge(child.Process{Out: report(t), Code: 4, OldVariables: true}, version, 0); !o.OldVariables {
		t.Error("what a run says of its variables does not reach its report")
	}
}

// TestTheRunThatSavesTheCertificateKeepsTheComparison - it takes the place of
// the report on the screen, so that report's comparison is made of it, and the
// next run is compared with it.
func TestTheRunThatSavesTheCertificateKeepsTheComparison(t *testing.T) {
	start := time.Date(2026, 12, 23, 14, 32, 0, 0, time.UTC)
	f := reported(t, start)
	saved := start.Add(time.Minute)
	save := func(at time.Time) {
		t.Helper()
		a := f.Authority()
		run, ok := a.Press(t.TempDir(), "ca", func(string) bool { return false }, at)
		if !ok {
			t.Fatalf("the certificate was not asked for: step %d", a.Step())
		}
		a.Finish(run.ID, child.Process{Out: report(t), Code: 4})
		if !f.Adopt(a) {
			t.Fatalf("the run that saved the certificate is not on the screen: step %d", a.Step())
		}
	}
	save(saved)
	if c := f.Changes(); c != nil {
		t.Errorf("the first report, after the certificate was saved, is compared with the run at %v", c.Then)
	}
	again := f.Again(saved.Add(time.Minute))
	if !f.Finish(again.ID, child.Process{Out: repaired(t), Code: 4}) {
		t.Fatal("the run after it was not taken")
	}
	if c := f.Changes(); c == nil || !c.Then.Equal(saved) || c.Gained() != 1 {
		t.Fatalf("the run after it: %+v", c)
	}
	last := saved.Add(2 * time.Minute)
	save(last)
	if c := f.Changes(); c == nil || !c.Then.Equal(saved) || !c.Now.Equal(last) || c.Count() != 0 {
		t.Errorf("saved again after a comparison: %+v", c)
	}
}
