package protocol

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// longestLine is the longest message read. The largest thing an assistant hands
// this server is a certificate or a token, which has a ceiling of its own far
// below this.
const longestLine = 4 << 20

// lines reads messages, one a line.
type lines struct {
	in *bufio.Reader
}

// next is the next line without its line break, and whether it was too long to
// keep. The rest of such a line is read and dropped, so the one after it is
// found where it starts. The error is the end of the input.
func (l lines) next() (line []byte, tooLong bool, err error) {
	for {
		part, err := l.in.ReadSlice('\n')
		if len(line)+len(part) > longestLine {
			tooLong, line = true, nil
		}
		if !tooLong {
			line = append(line, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && (len(line) > 0 || tooLong) {
			// The last line of the input may end without a line break.
			err = nil
		}
		return line, tooLong, err
	}
}

// asLine is a message the way it is sent.
//
// In ASCII alone: every other character goes out as an escape, so a message is
// one line to every reader and no code page can change it on the way. Text that
// is not UTF-8, which a path on Linux may hold, goes out with the replacement
// character rather than not at all.
func asLine(m object) []byte {
	text, err := json.Marshal(m, json.Deterministic(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		text = []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"the answer could not be written as JSON"}}`)
	}
	return append(escaped(text, notASCII), '\n')
}

// escaped is JSON with every character that is says yes to written as an
// escape. Outside its strings JSON is ASCII, so what is replaced always stands
// where an escape means the same character.
func escaped(text []byte, is func(rune) bool) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRune(text[i:])
		if is(r) {
			out = appendEscape(out, r)
		} else {
			out = append(out, text[i:i+size]...)
		}
		i += size
	}
	return out
}

func appendEscape(out []byte, r rune) []byte {
	for _, unit := range utf16.Encode([]rune{r}) {
		out = fmt.Appendf(out, `\u%04x`, unit)
	}
	return out
}

func notASCII(r rune) bool { return r > unicode.MaxASCII }

// unseen is a character a reader does not see and a model does: one that turns
// a line around, or spells a sentence in letters no screen shows. In the name of
// a certificate, which whoever made it chose, it is where instructions to an
// assistant would be hidden.
//
// Go calls some of these printable, because Unicode files them under letters and
// marks: the fillers of Hangul, the selectors of a variant, the empty Braille
// cell. A screen shows nothing for any of them (Unicode Standard Annex 44,
// Default_Ignorable_Code_Point).
func unseen(r rune) bool {
	return notASCII(r) && (!unicode.IsPrint(r) || r == emptyBraille ||
		unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector))
}

// emptyBraille is the Braille cell with no dot in it.
const emptyBraille = 0x2800

// Clean is text from the other side as one line of at most longest characters:
// what a log line and an error may repeat of it. Characters that move a
// terminal's cursor or reorder a line are dropped.
func Clean(text string, longest int) string {
	kept := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r), unseen(r):
			return -1
		}
		return r
	}, text)
	runes := []rune(kept)
	if len(runes) <= longest {
		return kept
	}
	return string(runes[:longest]) + "..."
}
