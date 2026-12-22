package node

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reads npm's configuration files the way npm reads them - ADR173,
// decided by the owner 2026-12-15.
//
// THE READER IS COPIED HERE RATHER THAN BORROWED FROM npm. npm's parser is npm's
// own code, loaded from a path that differs on every machine, and the script
// guard keeps code this program has not read out of the node process it starts
// (internal/guard/childscripts_test.go). So the rules are read once and written
// down: the ini package npm ships, decode and unsafe in lib/ini.js, identical in
// ini 4.1.3, 6.0.0 and 7.0.0 - read 2026-12-15 at
// https://github.com/npm/ini/blob/v7.0.0/lib/ini.js - and npm 12.2.3 carries
// ini 7. Measured beside it with probe S43 on npm 8.19.4, 10.8.2, 11.21.3 and
// 12.2.3: every case predicted from this reading came out as predicted.
//
// WHERE ini 3.0.1 DIFFERS, AND OLDER npm RELEASES CARRY IT, the file is not read
// as either: a section header with spaces after it is a header to ini 4 and a
// key to ini 3, so the keys below it are npm's or nobody's depending on the
// release.

// The three characters a JavaScript line ends at besides \r and \n, and the byte
// order mark JavaScript's trim takes off - spelled as numbers so this file stays
// ASCII.
const (
	lineSeparator      = rune(0x2028)
	paragraphSeparator = rune(0x2029)
	byteOrderMark      = rune(0xfeff)
	noBreakSpace       = rune(0xa0)
)

// iniEntry is one key at the top of a file, with the value ini left it.
//
// A VALUE IS WHAT JAVASCRIPT WOULD HOLD: a string, true or false, nil for null,
// a float64, a []any for a key written with [], or a map for a quoted value that
// is a JSON object. npm hands each to its own reading of the key, and a shape a
// key cannot take is a question this program does not answer.
type iniEntry struct {
	key   string
	value any
}

// iniFile is the top of one file: its keys in the order a JavaScript object
// keeps them - where each first appeared, holding the value it last took.
type iniFile struct {
	entries []iniEntry
}

// put files one value the way decode does. A key ending in [] gathers its
// values in a list, a key already holding a list adds to it whatever the
// brackets, and any other key takes the last value in its first place.
func (f *iniFile) put(raw string, value any) {
	key, gathers := raw, len(raw) > 2 && strings.HasSuffix(raw, "[]")
	if gathers {
		key = strings.TrimSuffix(raw, "[]")
	}
	if key == "__proto__" {
		return
	}
	at := f.index(key)
	if at < 0 {
		if gathers {
			value = []any{value}
		}
		f.entries = append(f.entries, iniEntry{key: key, value: value})
		return
	}
	held := f.entries[at].value
	list, isList := held.([]any)
	switch {
	case isList:
		f.entries[at].value = append(list, value)
	case gathers:
		f.entries[at].value = []any{held, value}
	default:
		f.entries[at].value = value
	}
}

func (f *iniFile) index(key string) int {
	for i, e := range f.entries {
		if e.key == key {
			return i
		}
	}
	return -1
}

// decodeIni reads the top of one file the way ini's decode does. The second
// answer is why this program cannot say what npm reads from the file, and empty
// when it can.
//
// ONLY THE TOP IS KEPT. A key under a section header is npm's only inside that
// section, and none of the keys this probe reads means anything there.
func decodeIni(text string) (iniFile, string) {
	var top iniFile
	if !utf8.ValidString(text) {
		return top, "it is not UTF-8 text, and it is read as UTF-8"
	}
	inSection, olderInSection := false, false
	for _, line := range iniLines(text) {
		if name, header, spaced := sectionOf(line); header {
			if why := collides(name); why != "" {
				return iniFile{}, why
			}
			inSection, olderInSection = true, olderInSection || !spaced
			continue
		}
		key, value, ok := keyLine(line)
		switch {
		case !ok:
		case !inSection:
			top.put(key, value)
		case !olderInSection && decides(strings.TrimSuffix(key, "[]")):
			return iniFile{}, "a section header with spaces after it stands above " + key + ", and releases " +
				"of the ini package read such a line differently - as a section, or as a key that leaves " + key + " at the top"
		}
	}
	return top, ""
}

// iniLines splits a file the way decode does - on every run of \r and \n -
// and drops the lines decode skips: empty, blank, and comments.
func iniLines(text string) []string {
	var lines []string
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
		rest := strings.TrimLeftFunc(line, jsSpace)
		if rest == "" || rest[0] == ';' || rest[0] == '#' {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// sectionOf reads the section half of decode's expression, ^\[([^\]]*)\]\s*$.
// spaced says there was white space after the bracket, which ini 3 does not
// allow.
func sectionOf(line string) (name any, header, spaced bool) {
	if !strings.HasPrefix(line, "[") {
		return nil, false, false
	}
	inside, after, closed := strings.Cut(line[1:], "]")
	if !closed || strings.TrimLeftFunc(after, jsSpace) != "" {
		return nil, false, false
	}
	return unsafe(inside), true, after != ""
}

// collides names a section that would replace one of the keys this probe
// reads. decode makes a section an object under its name, and a dotted name an
// object under its first part, so a section called ca or cafile.x takes the
// place of that key - and npm then reads an object where it wanted text.
func collides(name any) string {
	text, isText := name.(string)
	if !isText {
		return ""
	}
	first, _, _ := strings.Cut(text, ".")
	if decides(first) {
		return "a section named [" + text + "] takes the place of the key " + first
	}
	return ""
}

// keyLine reads the key half of decode's expression, ^([^=]+)(=(.*))?$, and
// both halves with unsafe. A key with no "=" holds true, and the words true,
// false and null are what they say.
//
// ok IS FALSE FOR A LINE THE EXPRESSION DOES NOT MATCH, which decode skips: one
// starting with "=", one whose value holds a line or paragraph separator, which
// "." does not cross, and one whose key is not text once unquoted.
func keyLine(line string) (string, any, bool) {
	name, raw, hasValue := strings.Cut(line, "=")
	if name == "" || hasValue && strings.ContainsAny(raw, string([]rune{lineSeparator, paragraphSeparator})) {
		return "", nil, false
	}
	key, isText := unsafe(name).(string)
	if !isText {
		return "", nil, false
	}
	var value any = true
	if hasValue {
		value = unsafe(raw)
	}
	switch value {
	case "true":
		value = true
	case "false":
		value = false
	case "null":
		value = nil
	}
	return key, value, true
}

// unsafe is ini's unsafe. A value in matching quotes is read as JSON once single
// quotes are taken off, and stays as it is when that fails. Any other value ends
// at the first ";" or "#" no backslash escapes, and a backslash escapes only
// those two and itself - before anything else it stays.
func unsafe(raw string) any {
	value := jsTrim(raw)
	if !quoted(value) {
		return unescaped(value)
	}
	if value[0] == '\'' {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "'"), "'")
	}
	var parsed any
	if json.Unmarshal([]byte(value), &parsed) == nil {
		return parsed
	}
	return value
}

func quoted(value string) bool {
	return strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) ||
		strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'")
}

// unescaped walks a value byte by byte, which is the walk unsafe makes over
// UTF-16 units: every character it looks for is ASCII, and no byte of a
// longer UTF-8 sequence is.
func unescaped(value string) string {
	var out strings.Builder
	escaped := false
	for i := 0; i < len(value) && (escaped || value[i] != ';' && value[i] != '#'); i++ {
		c := value[i]
		switch {
		case escaped && c != '\\' && c != ';' && c != '#':
			out.WriteByte('\\')
			out.WriteByte(c)
			escaped = false
		case escaped:
			out.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		default:
			out.WriteByte(c)
		}
	}
	if escaped {
		out.WriteByte('\\')
	}
	return jsTrim(out.String())
}

// jsSpace is JavaScript's \s, which is also what its trim takes off: Unicode's
// space separators, the ASCII spaces, the line and paragraph separators and the
// byte order mark. Go's unicode.IsSpace differs in two places - it takes U+0085
// and leaves the byte order mark - so it is not used.
func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', noBreakSpace, byteOrderMark, lineSeparator, paragraphSeparator:
		return true
	}
	return unicode.Is(unicode.Zs, r)
}

func jsTrim(s string) string { return strings.TrimFunc(s, jsSpace) }

// expand is npm's envReplace - config/lib/env-replace.js of npm 12.2.3, read
// 2026-12-15 at https://github.com/npm/cli/tree/v12.2.3/workspaces/config/lib -
// which every key and every text value goes through. ${NAME} becomes the
// variable's value, and stays as written when the variable is unset. An odd
// run of backslashes before it keeps it as written, and half of any run stays.
//
// ok IS FALSE FOR ${NAME?}. npm 12 reads the "?" as "empty when unset", and
// npm 8, 10 and 11 read it as part of the name, which no variable has, so they
// keep the reference as written - env-replace.js of npm 8.19.4, 10.8.2 and
// 11.0.0, read the same day at https://github.com/npm/cli
func expand(s string, lookup func(string) (string, bool)) (string, bool) {
	var out strings.Builder
	rest := s
	for {
		at := strings.Index(rest, "${")
		if at < 0 {
			out.WriteString(rest)
			return out.String(), true
		}
		name, asks, length := reference(rest[at+2:])
		if length < 0 {
			out.WriteString(rest[:at+2])
			rest = rest[at+2:]
			continue
		}
		if asks {
			return "", false
		}
		run := at - len(strings.TrimRight(rest[:at], `\`))
		out.WriteString(rest[:at-run])
		out.WriteString(replacement(run, name, lookup))
		rest = rest[at+2+length:]
	}
}

// reference reads what follows "${": a name of anything but $ { } and ?, an
// optional "?", and the closing brace. length is how much of after the
// reference takes, and -1 when there is none.
func reference(after string) (name string, asks bool, length int) {
	end := strings.IndexAny(after, "${}?")
	if end <= 0 {
		return "", false, -1
	}
	name, rest := after[:end], after[end:]
	if strings.HasPrefix(rest, "?") {
		asks, rest = true, rest[1:]
	}
	if !strings.HasPrefix(rest, "}") {
		return "", false, -1
	}
	return name, asks, len(after) - len(rest) + 1
}

// replacement is what one reference and the run of backslashes before it
// become.
func replacement(run int, name string, lookup func(string) (string, bool)) string {
	written := "${" + name + "}"
	if run%2 == 1 {
		return strings.Repeat(`\`, (run-1)/2) + written
	}
	if value, set := lookup(name); set {
		written = value
	}
	return strings.Repeat(`\`, run/2) + written
}
