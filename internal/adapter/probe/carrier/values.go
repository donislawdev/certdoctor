package carrier

import (
	"regexp"
	"strings"
	"unicode"
)

// This file is what the settings of these programs share: the variables Python
// fills into a value, and the letters it may read another way than this program.

// The forms Python's os.path.expandvars fills a variable in - Lib/posixpath.py
// and Lib/ntpath.py of CPython's 3.14 branch, read 2026-12-23: $NAME and ${NAME}
// everywhere, and %NAME% on Windows, where a dash belongs to a name too. A
// variable that is not set stays as it is written - measured by S48.
//
// LEFT OUT, NAMED: on Windows a doubled sign stands for one and single quotes
// keep what is in them as it is. A path written so is not found here, and that is
// a sentence.
var (
	dollarVariables  = regexp.MustCompile(`\$(?:\w+|\{[^}]*\})`)
	windowsVariables = regexp.MustCompile(`\$(?:[\w-]+|\{[^}]*\})|%[^%]+%`)
)

func (m machine) expanded(value string) string {
	written := dollarVariables
	if m.platform == "windows" {
		written = windowsVariables
	}
	return written.ReplaceAllStringFunc(value, func(form string) string {
		if value, set := m.lookup(strings.Trim(form, "${}%")); set {
			return value
		}
		return form
	})
}

// lettersUnsure is why a path out of a configparser file is not followed.
const lettersUnsure = "is written with a letter outside ASCII, which Python reads there by the code page of this " +
	"machine, so which file it names is not known here"

// lettersUnsure says a value out of such a file may not be the text this program
// read: on Windows configparser opens a file in the machine's code page, and
// this program reads UTF-8.
func (m machine) lettersUnsure(value string) bool {
	return m.platform == "windows" && strings.ContainsFunc(value, func(r rune) bool { return r > unicode.MaxASCII })
}

// manyLines says a value was written over more than one line.
func manyLines(value string) bool { return strings.Contains(value, "\n") }
