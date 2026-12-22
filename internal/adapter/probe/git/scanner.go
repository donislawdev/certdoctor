package git

import "errors"

// entry is one key git reads from one file, in the order it reads it. key is
// section, subsection and name joined with dots, the section and the name
// lower-cased, the subsection as written.
type entry struct {
	key      string
	value    string
	hasValue bool
}

// configScanner hands out a file one character at a time the way get_next_char
// does: CR LF is LF, and the end of the file reads as one more LF, for ever.
type configScanner struct {
	data []byte
	pos  int
	line int
	eof  bool
}

func (s *configScanner) next() byte {
	if s.pos >= len(s.data) {
		s.eof = true
		return '\n'
	}
	c := s.data[s.pos]
	s.pos++
	if c == '\r' && s.pos < len(s.data) && s.data[s.pos] == '\n' {
		c = '\n'
		s.pos++
	}
	if c == '\n' {
		s.line++
	}
	return c
}

// utf8BOM is skipped at the very start of a file, and a part of it is an error.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// parseConfig reads one config file the way git_parse_source does, and on a
// line git stops on returns that line's number with the error.
//
// IT IS GIT'S PARSER RATHER THAN A LOOK-ALIKE, because a look-alike that is
// wrong does not fail - it reads a path with a comment on the end of it, finds
// no such file and says nothing was set. S26 measured git reading a key on the
// line of its section header, a comment after a value and a quoted value, and
// stopping on a header with no closing bracket. A key before any section is read
// without one, as git reads it, and matches nothing here.
func parseConfig(data []byte) ([]entry, int, error) {
	s := &configScanner{data: data, line: 1}
	matched := 0
	for matched < len(utf8BOM) && matched < len(data) && data[matched] == utf8BOM[matched] {
		matched++
	}
	switch matched {
	case len(utf8BOM):
		s.pos = matched
	case 0:
	default:
		return nil, 1, errors.New("a partial byte order mark")
	}

	var entries []entry
	stem := ""
	comment := false
	for {
		start := s.line
		c := s.next()
		switch {
		case c == '\n':
			if s.eof {
				return entries, 0, nil
			}
			comment = false
		case comment, isSpace(c):
		case c == '#' || c == ';':
			comment = true
		case c == '[':
			name, ok := s.section()
			if !ok || name == "" {
				return nil, start, errors.New("a section header git cannot read")
			}
			stem = name + "."
		case isAlpha(c):
			e, ok := s.variable(stem, c)
			if !ok {
				return nil, start, errors.New("a key git cannot read")
			}
			entries = append(entries, e)
		default:
			return nil, start, errors.New("a line git cannot read")
		}
	}
}

// section is get_base_var and get_extended_base_var: a name of key characters
// and dots, lower-cased, or a name, white space and a quoted subsection kept as
// written, with a backslash escaping the character after it.
func (s *configScanner) section() (string, bool) {
	var name []byte
	for {
		c := s.next()
		switch {
		case s.eof:
			return "", false
		case c == ']':
			return string(name), true
		case isSpace(c):
			return s.subsection(name, c)
		case !isKeyChar(c) && c != '.':
			return "", false
		}
		name = append(name, toLower(c))
	}
}

func (s *configScanner) subsection(name []byte, c byte) (string, bool) {
	for {
		if c == '\n' {
			return "", false
		}
		if c = s.next(); !isSpace(c) {
			break
		}
	}
	if c != '"' {
		return "", false
	}
	name = append(name, '.')
	for {
		c = s.next()
		if c == '\n' {
			return "", false
		}
		if c == '"' {
			break
		}
		if c == '\\' {
			if c = s.next(); c == '\n' {
				return "", false
			}
		}
		name = append(name, c)
	}
	return string(name), s.next() == ']'
}

// variable is get_value: a name of key characters, lower-cased, then white
// space, then either the end of the line - a key with no value - or "=" and a
// value.
func (s *configScanner) variable(stem string, first byte) (entry, bool) {
	name := append([]byte(stem), toLower(first))
	var c byte
	for {
		c = s.next()
		if s.eof || !isKeyChar(c) {
			break
		}
		name = append(name, toLower(c))
	}
	for c == ' ' || c == '\t' {
		c = s.next()
	}
	if c == '\n' {
		return entry{key: string(name)}, true
	}
	if c != '=' {
		return entry{}, false
	}
	value, ok := s.value()
	return entry{key: string(name), value: value, hasValue: true}, ok
}

// value is parse_value: white space at either end is dropped, "#" and ";"
// outside quotes start a comment, double quotes group without being kept, and a
// backslash escapes a newline, t, b, n, a backslash or a quote - any other
// escape, and a quote left open at the end of the line, stop git.
func (s *configScanner) value() (string, bool) {
	var out []byte
	quote, comment := false, false
	trim := 0
	for {
		c := s.next()
		if c == '\n' {
			if quote {
				return "", false
			}
			if trim != 0 {
				out = out[:trim]
			}
			return string(out), true
		}
		switch {
		case comment:
			continue
		case isSpace(c) && !quote:
			if trim == 0 {
				trim = len(out)
			}
			if len(out) != 0 {
				out = append(out, c)
			}
			continue
		case !quote && (c == ';' || c == '#'):
			comment = true
			continue
		}
		trim = 0
		switch c {
		case '\\':
			escaped, continued, ok := s.escape()
			if !ok {
				return "", false
			}
			if !continued {
				out = append(out, escaped)
			}
		case '"':
			quote = !quote
		default:
			out = append(out, c)
		}
	}
}

// escape reads the character after a backslash in a value: a line end carries
// the value on to the next line, and t, b, n, a backslash and a quote stand for
// what parse_value makes of them. Anything else stops git.
func (s *configScanner) escape() (c byte, continued, ok bool) {
	switch c = s.next(); c {
	case '\n':
		return 0, true, true
	case 't':
		return '\t', false, true
	case 'b':
		return '\b', false, true
	case 'n':
		return '\n', false, true
	case '\\', '"':
		return c, false, true
	}
	return 0, false, false
}

// The character classes git's parser uses - sane_ctype, ASCII alone.
func isSpace(c byte) bool   { return c == ' ' || (c >= '\t' && c <= '\r') }
func isAlpha(c byte) bool   { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
func isKeyChar(c byte) bool { return isAlpha(c) || (c >= '0' && c <= '9') || c == '-' }
func toLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
