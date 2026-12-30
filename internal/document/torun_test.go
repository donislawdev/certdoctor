package document

import (
	"slices"
	"testing"
)

// TestEachCommandIsGatheredOnceByTheRightsItNeeds gathers the commands of a
// layer whose stores repeat a line, disagree on its rights in both orders,
// give the same note twice and give none: each line comes once, where it was
// first given, with the stricter rights, and with every note its stores give
// once - and what is left to fill in once, in the order the lines name it.
func TestEachCommandIsGatheredOnceByTheRightsItNeeds(t *testing.T) {
	const cert, alias = "<certificate.pem>", "<alias>"
	l := Layer{Stores: []Store{
		{Runtime: "system-store", Command: "user", Caveat: "dialog", Placeholders: []string{cert}},
		{Runtime: "java", Command: "keytool", NeedsAdmin: true, Caveat: "cmd.exe", Placeholders: []string{alias, cert}},
		{Runtime: "python", Command: "user", Caveat: "python reads again", Placeholders: []string{cert}},
		{Runtime: "curl", Trust: TrustYes},
		{Runtime: "git", Command: "append", Caveat: "rewritten", Placeholders: []string{}},
		{Runtime: "curl", Command: "append", NeedsAdmin: true, Placeholders: []string{}},
		{Runtime: "node", Command: "setx", Caveat: "dialog"},
		{Runtime: "system-store", Command: "machine", NeedsAdmin: true},
		{Runtime: "python", Command: "machine"},
	}}
	run := l.ToRun()
	for _, c := range []struct {
		name      string
		got, want []string
	}{
		{"lines as yourself", run.Yours.Lines, []string{"user", "setx"}},
		{"notes as yourself", run.Yours.Notes, []string{"dialog", "python reads again"}},
		{"lines as administrator", run.Admin.Lines, []string{"keytool", "append", "machine"}},
		{"notes as administrator", run.Admin.Notes, []string{"cmd.exe", "rewritten"}},
		{"parts to fill in", run.Placeholders, []string{cert, alias}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
	if run.Count() != 5 {
		t.Errorf("%d lines to run, want 5", run.Count())
	}
	if empty := (Layer{Stores: []Store{{Runtime: "curl", Trust: TrustYes}}}).ToRun(); empty.Count() != 0 || empty.Placeholders != nil {
		t.Errorf("a layer whose stores give no command has %+v to run", empty)
	}
}
