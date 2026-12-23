package words

import (
	"strings"
	"unicode/utf8"
)

// Sentence is what a program said, as a sentence of the window: starting with
// a capital when it starts with a word, and ending in one full stop. The
// command line, and Go under it, write their errors in lower case and mostly
// without the stop. Only a word gets the capital: a drive letter (c:) or a path
// is left exactly as it was written.
func Sentence(said string) string {
	said = strings.TrimRight(strings.TrimSpace(said), ".")
	first, size := utf8.DecodeRuneInString(said)
	second, _ := utf8.DecodeRuneInString(said[size:])
	if first >= 'a' && first <= 'z' && second >= 'a' && second <= 'z' {
		said = string(first-'a'+'A') + said[size:]
	}
	return said + "."
}
