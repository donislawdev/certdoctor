package words

import (
	"bytes"
	_ "embed" // for the words of the languages beside English
	"encoding/json"
	"fmt"
	"strings"
)

// Language is a language the window can write its own words in, by the tag
// its system and the toolkit know it by.
type Language string

// The languages of the window. English is the one its words are written in,
// in this package's maps, and every other is a file beside them with the same
// keys.
const (
	English Language = "en"
	Polish  Language = "pl"
)

//go:embed pl.json
var inPolish []byte

// languages is every language offered, in the order they are offered in, each
// with the name it gives itself - which reads the same whatever the window
// speaks now, so somebody who cannot read the language it is in finds theirs.
var languages = []struct {
	tag  Language
	name string
	file []byte
}{
	{English, "English", nil},
	{Polish, "Polski", inPolish},
}

// Languages are the languages the window can speak, in the order to offer
// them.
func Languages() []Language {
	tags := make([]Language, len(languages))
	for i, l := range languages {
		tags[i] = l.tag
	}
	return tags
}

// Name is what a language calls itself, and nothing for one the window does
// not have.
func (l Language) Name() string {
	for _, known := range languages {
		if known.tag == l {
			return known.name
		}
	}
	return ""
}

// ForSystem is the language to speak on a system set to locale - "pl",
// "pl-PL" or "pl_PL.UTF-8" - and English for one the window has no words in.
func ForSystem(locale string) Language {
	base := strings.ToLower(locale)
	if at := strings.IndexAny(base, "-_.@"); at >= 0 {
		base = base[:at]
	}
	if l := Language(base); l.Name() != "" {
		return l
	}
	return English
}

// translation is the window's words in one language, as its file holds them:
// the same keys as the maps of this package.
type translation struct {
	Words      map[Key]string       `json:"words"`
	Kinds      map[string]string    `json:"kinds"`
	Reasons    map[string]string    `json:"reasons"`
	Categories map[string]string    `json:"categories"`
	Toolkit    map[string]string    `json:"toolkit"`
	Tools      map[string]ToolWords `json:"tools"`
}

// spoken is the language the window speaks now. One for the whole program,
// because a program has one window, and touched only from the toolkit's own
// goroutine, as everything drawn is. Its zero value is English.
var spoken struct {
	tag Language
	translation
}

// Speak makes every word asked for from now on one of language l. Words
// already drawn stay as they are: the caller draws its screens again. A
// language the window does not have, and a file of one that does not read,
// leaves the window in the language it was in.
func Speak(l Language) error {
	for _, known := range languages {
		if known.tag != l {
			continue
		}
		t, err := readTranslation(known.file)
		if err != nil {
			return fmt.Errorf("the words of %q: %w", l, err)
		}
		spoken.tag, spoken.translation = l, t
		return nil
	}
	return fmt.Errorf("the window has no words in %q", l)
}

// Spoken is the language the window speaks now.
func Spoken() Language {
	if spoken.tag == "" {
		return English
	}
	return spoken.tag
}

// readTranslation reads the file of a language. No file is English, which is
// in this package's maps. A name in the file that this package does not read
// is refused, so a misspelled part of it cannot be words nobody sees.
func readTranslation(file []byte) (translation, error) {
	var t translation
	if file == nil {
		return t, nil
	}
	d := json.NewDecoder(bytes.NewReader(file))
	d.DisallowUnknownFields()
	err := d.Decode(&t)
	return t, err
}

// said is the text of key in the language spoken now, and its English when
// that language has none - or when the language is English.
func said[K comparable, V any](spoken, english map[K]V, key K) (V, bool) {
	if s, ok := spoken[key]; ok {
		return s, true
	}
	s, ok := english[key]
	return s, ok
}
