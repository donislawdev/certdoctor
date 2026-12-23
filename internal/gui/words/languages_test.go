package words

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// speakFor speaks l for one test and English again after it.
func speakFor(t *testing.T, l Language) {
	t.Helper()
	if err := Speak(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Speak(English); err != nil {
			t.Error(err)
		}
	})
}

// verbs is what a sentence takes, in order: the places a word or a number is
// put in.
func verbs(s string) string { return strings.Join(regexp.MustCompile(`%.`).FindAllString(s, -1), " ") }

// inEnglish is the window's words in English, as the file of a language would
// hold them.
func inEnglish() translation {
	t := translation{
		Words: map[Key]string{}, Kinds: kinds, Reasons: reasons, Categories: categories, Toolkit: toolkit, Tools: tools,
	}
	for _, m := range written {
		maps.Copy(t.Words, m)
	}
	return t
}

// texts is every word of a translation by the part of the catalogue it is in
// and its name there.
func texts(t translation) map[string]string {
	all := map[string]string{}
	for k, s := range t.Words {
		all["words/"+string(k)] = s
	}
	for part, m := range map[string]map[string]string{
		"kinds": t.Kinds, "reasons": t.Reasons, "categories": t.Categories, "toolkit": t.Toolkit,
	} {
		for k, s := range m {
			all[part+"/"+k] = s
		}
	}
	for id, w := range t.Tools {
		at := "tools/" + id + "/"
		all[at+"title"], all[at+"summary"], all[at+"action"], all[at+"ready"] = w.Title, w.Summary, w.Action, w.Ready
		for name, in := range w.Inputs {
			all[at+name+"/label"], all[at+name+"/hint"], all[at+name+"/example"] = in.Label, in.Hint, in.Example
		}
	}
	return all
}

// wrongWith is what is wrong with a translation beside the English: a word
// that is not there, one the English does not have, one that takes other
// things than the English does, and one with something in it a sentence of the
// window never has.
func wrongWith(english, translated map[string]string) []string {
	var wrong []string
	for name, s := range english {
		// The catalogue's words have no translation: that screen is for
		// whoever works on the window (T).
		if strings.HasPrefix(name, "words/cat.") {
			continue
		}
		got, there := translated[name]
		switch {
		case !there || strings.TrimSpace(got) == "":
			wrong = append(wrong, name+" has no text")
		case verbs(got) != verbs(s):
			wrong = append(wrong, name+" takes "+verbs(got)+", and the English takes "+verbs(s))
		case strings.TrimSpace(got) != got || strings.Contains(got, "  ") || strings.ContainsFunc(got, unwritten):
			wrong = append(wrong, name+" has space to spare or a character no sentence here has")
		case strings.HasSuffix(got, ".") != strings.HasSuffix(s, ".") && !strings.HasPrefix(name, "toolkit/"):
			wrong = append(wrong, name+" ends another way than the English does")
		}
	}
	for name := range translated {
		if _, there := english[name]; !there {
			wrong = append(wrong, name+" is a text for a word the window does not have")
		}
	}
	slices.Sort(wrong)
	return wrong
}

// unwritten is a character no sentence of the window has, in any language: an
// invisible one, a space that is not the ordinary one, and the en dash, the em
// dash, the ellipsis and the semicolon, which this project does not write.
func unwritten(r rune) bool {
	switch r {
	case ' ':
		return false
	case 0x2013, 0x2014, 0x2026, ';':
		return true
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zs)
}

// TestEveryLanguageSaysAllTheWindowSays - a language missing a word would
// show English in the middle of its own, and one whose sentence takes other
// things than the English would print %!s where a path should stand.
func TestEveryLanguageSaysAllTheWindowSays(t *testing.T) {
	for _, l := range languages {
		if l.file == nil {
			continue
		}
		read, err := readTranslation(l.file)
		if err != nil {
			t.Errorf("%s: %v", l.tag, err)
			continue
		}
		for _, wrong := range wrongWith(texts(inEnglish()), texts(read)) {
			t.Errorf("%s: %s", l.tag, wrong)
		}
	}
}

// TestTheLanguageCheckCanFail plants one of each thing it looks for.
func TestTheLanguageCheckCanFail(t *testing.T) {
	english := map[string]string{
		"words/a": "One.", "words/b": "%s of %d", "words/c": "Three", "words/d": "Four.",
		"words/cat.e": "for us", "words/f": "Six",
	}
	wrong := wrongWith(english, map[string]string{
		"words/b": "%d z %s", "words/c": "Trzy" + string(rune(0xa0)) + "i", "words/d": "Cztery", "words/g": "?", "words/f": "Six",
	})
	want := []string{
		"words/a has no text", "words/b takes %d %s, and the English takes %s %d",
		"words/c has space to spare or a character no sentence here has", "words/d ends another way than the English does",
		"words/g is a text for a word the window does not have",
	}
	if !slices.Equal(wrong, want) {
		t.Errorf("found %q, want %q", wrong, want)
	}
}

// TestTheWindowSpeaksTheLanguageItIsTold - every word asked for after Speak
// is one of that language, and English comes back whole.
func TestTheWindowSpeaksTheLanguageItIsTold(t *testing.T) {
	if Spoken() != English {
		t.Fatalf("the window starts in %q", Spoken())
	}
	polish, err := readTranslation(inPolish)
	if err != nil {
		t.Fatal(err)
	}
	speakFor(t, Polish)
	if Spoken() != Polish {
		t.Errorf("told Polish, the window says it speaks %q", Spoken())
	}
	tool, _ := Tool("jwt")
	for what, said := range map[string][2]string{
		"a word":             {T(NavTools), polish.Words[NavTools]},
		"a kind":             {Kind("trust_store"), polish.Kinds["trust_store"]},
		"a reason":           {Reason("timeout"), polish.Reasons["timeout"]},
		"a category":         {Category("tokens"), polish.Categories["tokens"]},
		"the toolkit's word": {Toolkit()["Cut"], polish.Toolkit["Cut"]},
		"a tool":             {tool.Title, polish.Tools["jwt"].Title},
	} {
		if said[0] != said[1] || said[1] == "" {
			t.Errorf("%s reads %q in Polish, and its file says %q", what, said[0], said[1])
		}
	}
	// What a language has no word for is said in English, and what no
	// language has is still said as it is spelled.
	if T(CatPalette) != catalogue[CatPalette] || T("no.such.key") != "<no.such.key>" || Kind("a_new_kind") != "a_new_kind" {
		t.Error("a word there is no Polish for is not shown in English, or as it is spelled")
	}
	if err := Speak(English); err != nil {
		t.Fatal(err)
	}
	if Spoken() != English || T(NavTools) != "Tools" || Kind("trust_store") != "Trust store" || Toolkit()["Cut"] != "Cut" {
		t.Error("the window does not speak English again after Polish")
	}
}

// TestALanguageTheWindowDoesNotHaveChangesNothing - by name, and by a file
// that does not read.
func TestALanguageTheWindowDoesNotHaveChangesNothing(t *testing.T) {
	speakFor(t, Polish)
	before := T(NavTools)
	if err := Speak("xx"); err == nil || Spoken() != Polish {
		t.Errorf("told xx, the window answers %v and speaks %q", err, Spoken())
	}
	whole := languages[1].file
	t.Cleanup(func() { languages[1].file = whole })
	for _, damaged := range []string{"{", `{"wrds": {}}`, `{"words": []}`} {
		languages[1].file = []byte(damaged)
		if err := Speak(Polish); err == nil || Spoken() != Polish || T(NavTools) != before {
			t.Errorf("%s: Speak answers %v and the window says %q", damaged, err, T(NavTools))
		}
	}
}

// TestTheSystemsLanguageIsRead - as each system spells it.
func TestTheSystemsLanguageIsRead(t *testing.T) {
	for locale, want := range map[string]Language{
		"pl": Polish, "pl-PL": Polish, "pl_PL.UTF-8": Polish, "PL": Polish, "en-US": English, "de-DE": English,
		"": English, "C": English, "plt-MG": English,
	} {
		if got := ForSystem(locale); got != want {
			t.Errorf("a system set to %q gets %q, want %q", locale, got, want)
		}
	}
}

// TestEachLanguageIsNamedInItself - and one there is not has no name.
func TestEachLanguageIsNamedInItself(t *testing.T) {
	if got := Languages(); !slices.Equal(got, []Language{English, Polish}) {
		t.Errorf("offered %q", got)
	}
	if English.Name() != "English" || Polish.Name() != "Polski" || Language("xx").Name() != "" {
		t.Errorf("named %q, %q and %q", English.Name(), Polish.Name(), Language("xx").Name())
	}
}
