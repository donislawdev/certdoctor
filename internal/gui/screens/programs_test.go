package screens

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/gui/model"
	"github.com/donislawdev/certdoctor/internal/gui/parts"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// goingPast is a program that goes past the proxy this account's settings name.
func goingPast(name string) model.Program {
	return model.Program{Name: name, Way: model.WayPast, DecidedBy: model.ByNothing, Proxy: "proxy.example:8080",
		NamedBy: model.BySystemSettings, Command: "setx HTTPS_PROXY http://proxy.example:8080", Caveat: "it reaches every program",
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
	l.Programs = []model.Program{goingPast("git"), goingPast("curl"), {Name: "npm", Way: model.WayDirect, DecidedBy: model.ByNothing}}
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
		p    model.Program
		want []parts.FieldRow
	}{
		{"past the account's proxy", model.Program{Way: model.WayPast, DecidedBy: model.ByNothing, Proxy: proxy, NamedBy: model.BySystemSettings},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramNamedIn, words.T(words.ProgramBySystem), words.ProgramNotRead)}},
		{"past the script's proxy", model.Program{Way: model.WayPast, DecidedBy: model.ByNothing, Proxy: proxy, NamedBy: model.ByScript},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramNamedIn, words.T(words.ProgramByScript), words.ProgramNotRead)}},
		{"kept from the settings by a variable", model.Program{Way: model.WayPast, DecidedBy: model.ByEnvironment, Setting: "NO_PROXY",
			Proxy: proxy, NamedBy: model.BySystemSettings},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramDecidedBy, "NO_PROXY", words.ProgramSwitchedOff),
				row(words.ProgramNamedIn, words.T(words.ProgramBySystem), words.ProgramNotRead)}},
		{"through its own", model.Program{Way: model.WayProxy, DecidedBy: model.ByOwnSettings, Setting: "https-proxy", File: "/home/jdoe/.npmrc", Proxy: proxy},
			[]parts.FieldRow{row(words.EvProxy, proxy, ""), row(words.ProgramDecidedBy, "https-proxy in /home/jdoe/.npmrc", "")}},
		{"told to leave this address out", model.Program{Way: model.WayDirect, DecidedBy: model.ByEnvironment, Setting: "NO_PROXY"},
			[]parts.FieldRow{row(words.ProgramDecidedBy, "NO_PROXY", words.ProgramLeftOut)}},
		{"nothing names a proxy", model.Program{Way: model.WayDirect, DecidedBy: model.ByNothing},
			[]parts.FieldRow{row(words.ProgramDecidedBy, words.T(words.ProgramByNothing), "")}},
		{"not established", model.Program{Way: model.WayUnknown, Why: "nobody said"},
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
	c := compared(model.Warn, model.Pass)
	c.Programs = []model.ProgramChange{
		{Name: "git", Was: goingPast("git"), Is: model.Program{Name: "git", Way: model.WayProxy, Proxy: "proxy.example:8080"}},
		{Name: "yarn", Was: model.Program{Name: "yarn", Way: model.WayDirect}, Gone: true},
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
