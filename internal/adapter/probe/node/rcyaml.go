package node

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// This file reads the few settings this program asks for out of .yarnrc.yml and
// pnpm's config.yaml - ADR177.
//
// IT IS NOT A YAML PARSER, AND IT SAYS SO WHEN IT MEETS ONE'S WORK. The settings
// that decide trust are one line each - a key, a colon and a word, a path or a
// true - and every file measured or documented writes them so. A parser for the
// whole language would be a dependency for five keys. What this reader takes is
// the top of the file, a key to a line, and anything else about a key it was
// asked for is a sentence rather than a guess.

// yamlTop is the top of one file: the keys asked for that hold one word, and the
// lines under every key, for the settings that hold more.
type yamlTop struct {
	path    string
	scalars configLayer
	// keys are every key at the top of the file, asked for or not.
	keys map[string]bool
	// quoted are the keys whose value stood in quotes, which YAML never reads as
	// true, false or null.
	quoted map[string]bool
	bodies map[string]string
}

// yamlKey is a key at the start of a line: a plain word, or one in quotes.
var yamlKey = regexp.MustCompile(`^(?:([A-Za-z_][\w.-]*)|"([^"\\]+)"|'([^']+)') *:(?:[ \t]+(.*))?$`)

// topOf reads the top of one file. asked are the keys whose one word this
// program needs. The sentence is why it cannot say what the file holds for them.
func topOf(path, text string, asked ...string) (yamlTop, string) {
	top := yamlTop{path: path, keys: map[string]bool{}, quoted: map[string]bool{}, bodies: map[string]string{}}
	if !utf8.ValidString(text) {
		return top, path + ": it is not UTF-8 text, and it is read as UTF-8"
	}
	current := ""
	for _, line := range strings.Split(strings.TrimPrefix(text, string(byteOrderMark)), "\n") {
		line = strings.TrimRight(line, " \t\r")
		bare := strings.TrimLeft(line, " \t")
		switch {
		case bare == "" || bare[0] == '#' || line == "---":
			continue
		case current != "" && (bare != line || strings.HasPrefix(line, "- ")):
			top.bodies[current] += line + "\n"
			continue
		}
		parts := yamlKey.FindStringSubmatch(line)
		if parts == nil {
			return top, fmt.Sprintf("%s holds a line this program does not read, %q", path, line)
		}
		current = parts[1] + parts[2] + parts[3]
		if top.keys[current] {
			return top, path + " holds " + current + " twice"
		}
		top.keys[current] = true
		if !slices.Contains(asked, current) {
			continue
		}
		value, quoted, ok := yamlScalar(parts[4])
		if !ok {
			return top, fmt.Sprintf("%s in %s is written in a form this program does not read", current, path)
		}
		top.quoted[current] = quoted
		top.scalars.set(current, value, origin{file: path})
	}
	for _, key := range asked {
		if top.bodies[key] != "" {
			return top, fmt.Sprintf("%s in %s is written over more than one line, which this program does not read", key, path)
		}
	}
	return top, ""
}

// singleQuoted is a value in single quotes, where a quote is written twice, and
// what follows it.
var singleQuoted = regexp.MustCompile(`^'((?:[^']|'')*)'(.*)$`)

// yamlScalar is one word of YAML: plain up to a comment, or in either kind of
// quotes. A plain word starting with one of YAML's own signs is something else.
func yamlScalar(raw string) (value string, quoted, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] == '#' {
		return "", false, true
	}
	switch raw[0] {
	case '"':
		// THE ESCAPES ARE READ AS JSON'S, which are the ones a path or a word has a
		// use for. JSON refuses the rest of YAML's, and so does this.
		decoder := json.NewDecoder(strings.NewReader(raw))
		if decoder.Decode(&value) != nil {
			return "", false, false
		}
		return value, true, onlyComment(raw[decoder.InputOffset():])
	case '\'':
		parts := singleQuoted.FindStringSubmatch(raw)
		if parts == nil {
			return "", false, false
		}
		return strings.ReplaceAll(parts[1], "''", "'"), true, onlyComment(parts[2])
	}
	if strings.ContainsRune("[]{}&*!|>@%`,?-", rune(raw[0])) || strings.Contains(raw, ": ") {
		return "", false, false
	}
	value, _, _ = strings.Cut(raw, " #")
	return strings.TrimSpace(value), false, true
}

// onlyComment says nothing but a comment follows a closing quote.
func onlyComment(rest string) bool {
	return strings.TrimSpace(rest) == "" || strings.HasPrefix(rest, " ") && strings.HasPrefix(strings.TrimSpace(rest), "#")
}
