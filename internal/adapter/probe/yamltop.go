package probe

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// This file reads the few settings the probes ask for out of a YAML file:
// .yarnrc.yml, pnpm's config.yaml - ADR177 - and Conda's .condarc - ADR183.
//
// IT IS NOT A YAML PARSER, AND IT SAYS SO WHEN IT MEETS ONE'S WORK. The settings
// that decide trust are one line each - a key, a colon and a word, a path or a
// true - and every file measured or documented writes them so. A parser for the
// whole language would be a dependency for a handful of keys. What this reader
// takes is the top of the file, a key to a line, and anything else about a key
// it was asked for is a sentence rather than a guess.

// byteOrderMark is the mark a UTF-8 file may begin with, spelled as a number so
// this file stays ASCII.
const byteOrderMark = rune(0xfeff)

// YAMLTop is the top of one file: the keys asked for that hold one word, and the
// lines under every key, for the settings that hold more.
type YAMLTop struct {
	// Words are the keys asked for, in the order the file holds them.
	Words []YAMLWord
	// Keys are every key at the top of the file, asked for or not.
	Keys map[string]bool
	// Bodies are the lines under each key.
	Bodies map[string]string
}

// YAMLWord is one key and the one word it holds, which is empty when the key
// holds nothing.
type YAMLWord struct {
	Key, Value string
	// Quoted says the value stood in quotes, which YAML never reads as true,
	// false or null.
	Quoted bool
	// Note is the comment after the value on its line, from its "#" on. Conda
	// reads one there that puts a value above every other.
	Note string
}

// Word is what the file holds for one of the keys asked for.
func (t YAMLTop) Word(key string) (YAMLWord, bool) {
	for _, word := range t.Words {
		if word.Key == key {
			return word, true
		}
	}
	return YAMLWord{}, false
}

// yamlKey is a key at the start of a line: a plain word, or one in quotes.
var yamlKey = regexp.MustCompile(`^(?:([A-Za-z_][\w.-]*)|"([^"\\]+)"|'([^']+)') *:(?:[ \t]+(.*))?$`)

// TopOfYAML reads the top of one file. asked are the keys whose one word a probe
// needs. The sentence is why it cannot say what the file holds for them.
//
// A LINE IT DOES NOT READ IS NAMED BY ITS NUMBER, NEVER QUOTED. These files hold
// the tokens and passwords of registries and proxies too, and a sentence here
// reaches the report - inviolable rule 17.
func TopOfYAML(path, text string, asked ...string) (YAMLTop, string) {
	top := YAMLTop{Keys: map[string]bool{}, Bodies: map[string]string{}}
	if !utf8.ValidString(text) {
		return top, path + ": it is not UTF-8 text, and it is read as UTF-8"
	}
	current := ""
	for i, line := range strings.Split(strings.TrimPrefix(text, string(byteOrderMark)), "\n") {
		line = strings.TrimRight(line, " \t\r")
		bare := strings.TrimLeft(line, " \t")
		switch {
		case bare == "" || bare[0] == '#' || line == "---":
			continue
		case current != "" && (bare != line || strings.HasPrefix(line, "- ")):
			top.Bodies[current] += line + "\n"
			continue
		}
		parts := yamlKey.FindStringSubmatch(line)
		if parts == nil {
			return top, UnreadLine(path, i+1)
		}
		current = parts[1] + parts[2] + parts[3]
		if top.Keys[current] {
			return top, path + " holds " + current + " twice"
		}
		top.Keys[current] = true
		if !slices.Contains(asked, current) {
			continue
		}
		word, ok := WordOfYAML(parts[4])
		if !ok {
			return top, fmt.Sprintf("%s in %s is written in a form this program does not read", current, path)
		}
		word.Key = current
		top.Words = append(top.Words, word)
	}
	for _, key := range asked {
		if top.Bodies[key] != "" {
			return top, fmt.Sprintf("%s in %s is written over more than one line, which this program does not read", key, path)
		}
	}
	return top, ""
}

// UnreadLine is the sentence for a line of a settings file no reader here takes.
func UnreadLine(path string, number int) string {
	return fmt.Sprintf("%s holds a line this program does not read, line %d", path, number)
}

// singleQuoted is a value in single quotes, where a quote is written twice, and
// what follows it.
var singleQuoted = regexp.MustCompile(`^'((?:[^']|'')*)'(.*)$`)

// WordOfYAML is one word of YAML: plain up to a comment, or in either kind of
// quotes. A plain word starting with one of YAML's own signs is something else.
func WordOfYAML(raw string) (YAMLWord, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] == '#' {
		return YAMLWord{Note: raw}, true
	}
	switch raw[0] {
	case '"':
		// THE ESCAPES ARE READ AS JSON'S, which are the ones a path or a word has a
		// use for. JSON refuses the rest of YAML's, and so does this.
		word := YAMLWord{Quoted: true}
		decoder := json.NewDecoder(strings.NewReader(raw))
		if decoder.Decode(&word.Value) != nil {
			return YAMLWord{}, false
		}
		return word.noted(raw[decoder.InputOffset():])
	case '\'':
		parts := singleQuoted.FindStringSubmatch(raw)
		if parts == nil {
			return YAMLWord{}, false
		}
		return YAMLWord{Value: strings.ReplaceAll(parts[1], "''", "'"), Quoted: true}.noted(parts[2])
	}
	if strings.ContainsRune("[]{}&*!|>@%`,?-", rune(raw[0])) || strings.Contains(raw, ": ") {
		return YAMLWord{}, false
	}
	word := YAMLWord{Value: raw}
	if at := strings.IndexByte(raw, '#'); at > 0 {
		word.cut(at)
	}
	return word, true
}

// cut ends a plain word at the first "#" with a space or a tab before it, from
// the one at this place on.
func (w *YAMLWord) cut(at int) {
	for ; at < len(w.Value); at++ {
		if w.Value[at] == '#' && (w.Value[at-1] == ' ' || w.Value[at-1] == '\t') {
			w.Note = w.Value[at:]
			w.Value = strings.TrimSpace(w.Value[:at])
			return
		}
	}
}

// noted takes what follows a closing quote, where only a comment may stand.
func (w YAMLWord) noted(rest string) (YAMLWord, bool) {
	note := strings.TrimSpace(rest)
	if note != "" && (note[0] != '#' || note == rest) {
		return YAMLWord{}, false
	}
	w.Note = note
	return w, true
}
