package render

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Visible is visible for whoever else shows somebody's text on a terminal: the
// command line showing a line it reads key by key, so what is typed looks the
// way a report would print it (OBS238).
func Visible(s string) string { return visible(s) }

// visible turns every byte a terminal would ACT ON into something it merely
// shows. It is applied to every piece of text that came from the machine being
// diagnosed, unconditionally.
//
// WHY UNCONDITIONALLY, AND WHY --no-color DOES NOT COVER THIS. That switch turns
// off the escape sequences THIS PROGRAM ADDS. It does nothing about sequences the
// program merely PASSES THROUGH out of somebody's environment - measured on
// 2026-08-06: HTTPS_PROXY carrying an escape sequence rendered the report in
// colour, with --no-color asked for. The appearance guard is blind to it by
// construction: it reads OUR source for literal sequences, and these bytes are
// not in our source, they are in the data.
//
// WHAT IT WOULD COST IF LEFT. Not decoration. A value can repaint a row, hide
// text, or move the cursor - so a FAIL row can be made to read as a pass. That
// exact failure is on record in the rule set this project follows: a field from
// somebody else's file rendered a refusal as a green approval.
//
// IT ESCAPES RATHER THAN DELETES, and that is the whole design. Dropping the
// bytes would quietly show a value that is not the value on the machine - the
// silence this tool exists to prevent, committed by the tool itself. A reader
// sees \x1b and knows something odd is in their environment, which is a finding.
//
// WHAT IT COVERS: C0 controls, DEL, the C1 range, the bidirectional overrides
// that reorder a line visually, and bytes that are not valid UTF-8 at all.
//
// WHAT IT DOES NOT COVER, written here rather than discovered later: characters
// that are legitimate text and merely look like other text - a Cyrillic letter
// shaped like a Latin one. Those cannot be escaped without mangling every
// ordinary non-English value, and no amount of escaping makes two identical
// shapes distinguishable on a terminal.
func visible(s string) string {
	if !hasUnsafe(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			// Not valid UTF-8. The byte is shown as itself rather than replaced
			// with a substitution character, so the report says what is really
			// there instead of what a decoder made of it.
			b.WriteString(notText(s[i]))
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// notText is HOW THIS PROGRAM SPELLS A BYTE THAT IS NOT TEXT, and it lives once
// because two surfaces have to say the same thing about the same byte.
//
// Both renderers meet this case and until 2026-09-04 they answered it
// differently: the terminal wrote the byte as itself, and encoding/json quietly
// swapped it for U+FFFD - so one run produced two documents disagreeing about a
// value, and --json was the one that invented. A second spelling of this would
// bring that back by a slower route.
func notText(b byte) string { return fmt.Sprintf(`\x%02x`, b) }

// decodable rewrites the bytes of s that are not valid UTF-8, and leaves
// everything else exactly as it is.
//
// IT IS DELIBERATELY NARROWER THAN visible, AND THE DIFFERENCE IS THE WHOLE
// POINT. A terminal INTERPRETS an escape sequence or a bidirectional override,
// so those have to be defanged before they reach one. A JSON consumer does not:
// it decodes an escaped override back into the character and gets the value
// that was really there, which is what a machine readable document is for. The one thing JSON
// cannot carry is a byte that is not text at all, and there encoding/json
// substitutes without saying so - the single case where the document stops being
// a record of the machine and becomes a record of a decoder.
func decodable(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteString(notText(s[i]))
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// hasUnsafe is the fast path. Almost every value in almost every report is
// ordinary text, and rebuilding those rune by rune would cost the common case to
// pay for the rare one.
func hasUnsafe(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unsafeRune(r) {
			return true
		}
	}
	return false
}

// unsafeRune reports whether a terminal would treat r as an instruction rather
// than as a character.
//
// The bidirectional set is the least obvious entry and it is here on a measured
// case: an invisible override reorders the rest of the line, so a value can be
// made to read as a different value - including in the editor of whoever opens
// the report to look into it.
func unsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
