package screens

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// goingPast is a program that goes past the proxy this account's settings name.
func goingPast(name string) document.Program {
	return document.Program{Name: name, Way: document.WayPast, DecidedBy: document.ByNothing, Proxy: "proxy.example:8080",
		NamedBy: document.BySystemSettings, Command: "setx HTTPS_PROXY http://proxy.example:8080", Caveat: "it reaches every program",
		Notes: []string{"a note of the report"}}
}

// TestTheProgramsStandFirstOnThePageOfTheirLayer: before the places the proxy
// is read from, with the command where there is one, and a layer without
// programs has no such card.
func TestTheProgramsStandFirstOnThePageOfTheirLayer(t *testing.T) {
	newApp(t)
	l := fixture(t, "example-com.json").Layers[2]
	if slices.Contains(texts(layerDetail(l, -1, nil)), words.T(words.ProgramsCard)) {
		t.Error("a layer without programs has a card of them")
	}
	l.Programs = []document.Program{goingPast("git"), goingPast("curl"), {Name: "npm", Way: document.WayDirect, DecidedBy: document.ByNothing}}
	got := texts(layerDetail(l, -1, nil))
	programs, places := slices.Index(got, words.T(words.ProgramsCard)), slices.Index(got, words.Kind("proxy_stack"))
	if programs < 0 || places < 0 || programs > places {
		t.Errorf("the programs are at %d and the places at %d", programs, places)
	}
	said := strings.Join(got, "\n")
	for _, want := range []string{"git, curl", words.T(words.ProgramPast), "proxy.example:8080", words.T(words.ProgramBySystem),
		"setx HTTPS_PROXY http://proxy.example:8080", "it reaches every program", "a note of the report",
		"npm", words.T(words.ProgramDirect)} {
		if !strings.Contains(said, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	if n := strings.Count(said, "setx HTTPS_PROXY"); n != 1 {
		t.Errorf("one command for two programs stands on the page %d times", n)
	}
}

// TestTheRowsOfAProgramSayWhatDecides: every way and every kind of place, as
// the labels and the values a person reads.
func TestTheRowsOfAProgramSayWhatDecides(t *testing.T) {
	const proxy = "proxy.example:8080"
	row := func(label words.Key, value string, note words.Key) parts.FieldRow {
		r := parts.FieldRow{Label: words.T(label), Value: value}
		if note != "" {
			r.Note = strings.ReplaceAll(words.T(note), "%s", "git, curl")
		}
		return r
	}
	for _, c := range []struct {
		name string
		p    document.Program
		want []parts.FieldRow
	}{
		{"past the account's proxy", document.Program{Way: document.WayPast, DecidedBy: document.ByNothing, Proxy: proxy, NamedBy: document.BySystemSettings},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramNamedIn, words.T(words.ProgramBySystem), words.ProgramNotRead)}},
		{"past the script's proxy", document.Program{Way: document.WayPast, DecidedBy: document.ByNothing, Proxy: proxy, NamedBy: document.ByScript},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramNamedIn, words.T(words.ProgramByScript), words.ProgramNotRead)}},
		{"kept from the settings by a variable", document.Program{Way: document.WayPast, DecidedBy: document.ByEnvironment, Setting: "NO_PROXY",
			Proxy: proxy, NamedBy: document.BySystemSettings},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramDecidedBy, "NO_PROXY", words.ProgramSwitchedOff),
				row(words.ProgramNamedIn, words.T(words.ProgramBySystem), words.ProgramNotRead)}},
		{"through its own", document.Program{Way: document.WayProxy, DecidedBy: document.ByOwnSettings, Setting: "https-proxy", File: "/home/jdoe/.npmrc", Proxy: proxy},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramDecidedBy, "https-proxy in /home/jdoe/.npmrc", "")}},
		{"told to leave this address out", document.Program{Way: document.WayDirect, DecidedBy: document.ByEnvironment, Setting: "NO_PROXY"},
			[]parts.FieldRow{row(words.ProgramDecidedBy, "NO_PROXY", words.ProgramLeftOut)}},
		{"nothing names a proxy", document.Program{Way: document.WayDirect, DecidedBy: document.ByNothing},
			[]parts.FieldRow{row(words.ProgramDecidedBy, words.T(words.ProgramByNothing), "")}},
		{"not established", document.Program{Way: document.WayUnknown, Why: "nobody said"},
			[]parts.FieldRow{row(words.ProgramWhy, "nobody said", "")}},
	} {
		if got := programRows("git, curl", c.p); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

// TestAProgramThatGoesAnotherWayIsOnThePageOfWhatChanged, and the sentence under
// the verdict counts the ones that go through the proxy now.
func TestAProgramThatGoesAnotherWayIsOnThePageOfWhatChanged(t *testing.T) {
	newApp(t)
	c := compared(document.Warn, document.Pass)
	c.Programs = []document.ProgramChange{
		{Name: "git", Was: goingPast("git"), Is: document.Program{Name: "git", Way: document.WayProxy, Proxy: "proxy.example:8080"}},
		{Name: "yarn", Was: document.Program{Name: "yarn", Way: document.WayDirect}, Gone: true},
	}
	said := strings.Join(texts(ChangesPage(c)), "\n")
	for _, want := range []string{words.T(words.ProgramsCard), "git", words.T(words.ProgramPast), words.T(words.ProgramViaProxy),
		"proxy.example:8080", "yarn", words.T(words.ChangesAbsent)} {
		if !strings.Contains(said, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	const want = "Compared with the run at 14:32. The result went from WARN to PASS. Programs that now go through the proxy: 1. " +
		"Listed under What changed: 3."
	if got := sinceSentence(c); got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}
