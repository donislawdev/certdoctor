package screens

import (
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/model"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// at is a time of day on a day of December 2026.
func at(day, hour, minute int) time.Time {
	return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
}

// compared is what the window compares: two results nine minutes apart.
func compared(was, is model.Status, stores ...model.StoreChange) model.Changes {
	return model.Changes{
		Then: at(23, 14, 32), Now: at(23, 14, 41),
		Was: model.Verdict{Status: was, Sentence: "no store here trusts it"}, Is: model.Verdict{Status: is}, Stores: stores,
	}
}

// TestTheSentenceUnderTheVerdictSaysWhatMovedAndLeavesNothingOut - a change
// it does not name is counted with the rest, so the sentence is never read as
// all there was, and nothing changed is said in as many words.
func TestTheSentenceUnderTheVerdictSaysWhatMovedAndLeavesNothingOut(t *testing.T) {
	yes := model.StoreChange{Runtime: "java", Was: model.TrustNo, Is: model.TrustYes}
	no := model.StoreChange{Runtime: "git", Was: model.TrustYes, Is: model.TrustNo}
	gone := model.StoreChange{Runtime: "pip", Was: model.TrustYes, Gone: true}
	with := func(c model.Changes, change func(*model.Changes)) model.Changes {
		change(&c)
		return c
	}
	for _, c := range []struct {
		label   string
		changes model.Changes
		want    string
	}{
		{"nothing", compared(model.Fail, model.Fail),
			"Compared with the run at 14:32. Nothing changed: every layer and every trust store has the same result, and every program goes to the server the same way."},
		{"the result and two stores", compared(model.Fail, model.Pass, yes, yes),
			"Compared with the run at 14:32. The result went from FAIL to PASS. Trust stores that now trust this server: 2."},
		{"both ways", compared(model.Fail, model.Fail, yes, no),
			"Compared with the run at 14:32. The result is still FAIL. Trust stores that now trust this server: 1. Trust stores that no longer trust this server: 1."},
		{"one it does not name", compared(model.Pass, model.Pass, gone),
			"Compared with the run at 14:32. The result is still PASS. Listed under What changed: 1."},
		{"some it names and one it does not", compared(model.Fail, model.Pass, yes, gone),
			"Compared with the run at 14:32. The result went from FAIL to PASS. Trust stores that now trust this server: 1. Listed under What changed: 3."},
		{"the same result for another reason", with(compared(model.Fail, model.Fail), func(c *model.Changes) { c.Reason = true }),
			"Compared with the run at 14:32. The result is still FAIL, but the report explains it differently."},
		{"another certificate, and a run of the day before",
			with(compared(model.Pass, model.Pass), func(c *model.Changes) { c.Leaf, c.Then = &model.LeafChange{}, at(22, 23, 59) }),
			"Compared with the run at 2026-12-22 23:59. The result is still PASS. The server sent another certificate."},
	} {
		if got := sinceSentence(c.changes); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.label, got, c.want)
		}
	}
	if Since(nil) != nil || changedLine(nil) != "" {
		t.Error("a report with nothing to compare with says something about it")
	}
	if none, some := compared(model.Fail, model.Fail), compared(model.Fail, model.Pass, yes); changedLine(&none) != "" ||
		changedLine(&some) != "Changes: 2, since 14:32" {
		t.Errorf("the list's entry says %q and %q", changedLine(&none), changedLine(&some))
	}
}

// TestACommandThisWindowCannotSeeIsSaidUnderTheVerdict - by the kind of
// command, and nothing when no command of the report sets a variable.
func TestACommandThisWindowCannotSeeIsSaidUnderTheVerdict(t *testing.T) {
	newApp(t)
	for kind, want := range map[model.VariableCommand]words.Key{model.ForAccount: words.ChangesAccount, model.ForShell: words.ChangesShell, model.NoVariable: ""} {
		c := compared(model.Fail, model.Fail)
		c.Variable = kind
		said := strings.Join(texts(Since(&c)), "\n")
		for _, key := range []words.Key{words.ChangesAccount, words.ChangesShell} {
			if got := strings.Contains(said, words.T(key)); got != (key == want) {
				t.Errorf("kind %d: %q said %v", kind, key, got)
			}
		}
	}
}

// TestWhatChangedHasAPageThatListsAllOfIt draws the page from two reports of
// the window's tests, reached from the list as a layer is.
func TestWhatChangedHasAPageThatListsAllOfIt(t *testing.T) {
	newApp(t)
	was, is := fixture(t, "untrusted-root.json"), fixture(t, "wrong-host.json")
	c := model.Compare(was, is)
	c.Then, c.Now = at(23, 14, 32), at(23, 14, 41)
	c.Was.Status = model.Unknown
	last := len(is.Layers)
	o, v := Report(icon(t), is, last-1, -1, Authority{}, &c)
	w := test.NewTempWindow(t, o)
	w.Resize(fyne.NewSize(look.WindowWidth, look.WindowHeight))

	v.Choose(last)
	if v.Chosen() != last || v.shown.Objects[0] != v.pages[last] {
		t.Fatalf("what changed is at %d and the screen shows %d", last, v.Chosen())
	}
	said := strings.Join(texts(v.pages[last].Content), "\n")
	want := []string{was.Verdict.Sentence, c.Leaf.Was.Fingerprint, c.Leaf.Is.Fingerprint, words.T(words.ChangesLeafCard)}
	for _, s := range c.Stores {
		want = append(want, s.Runtime)
	}
	for _, l := range c.Layers {
		want = append(want, l.Is.Name, l.Is.Detail)
	}
	for _, w := range want {
		if !strings.Contains(said, w) {
			t.Errorf("the page does not say %q", w)
		}
	}

	// A kind of change there was none of has no card.
	only := strings.Join(texts(ChangesPage(compared(model.Pass, model.Pass, c.Stores[0]))), "\n")
	for _, key := range []words.Key{words.ChangesSaid, words.ChangesLayersCard, words.ChangesLeafCard} {
		if strings.Contains(only, words.T(key)) {
			t.Errorf("a page of one store's change has %q", words.T(key))
		}
	}
	reason := compared(model.Fail, model.Fail)
	reason.Reason = true
	if said := strings.Join(texts(ChangesPage(reason)), "\n"); !strings.Contains(said, reason.Was.Sentence) {
		t.Error("the page of another reason does not say the earlier one")
	}
	if !strings.Contains(only, words.T(words.ChangesStoresCard)) {
		t.Error("a page of one store's change has no card of stores")
	}
}
