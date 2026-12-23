package spec

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Outcome is what a tool gives back: the same four parts from every tool, so
// the terminal and the window draw all of them with one piece of code each
// (ADR141 point 5).
type Outcome struct {
	// Notes say what the tool did to its input before reading it - a prefix
	// taken off, quotes removed - so nothing is changed without saying so.
	Notes []string
	// Checks are the tool's judgements, each with one of the four statuses.
	Checks []Check
	// Data is what the tool found, typed by the tool, for a script to read. It
	// goes into the document as it marshals.
	Data any
	// View is what a person is shown, as blocks of the closed list below.
	View []Block
}

// Breach says how an outcome breaks what every surface draws it by - a status
// outside the four, a block of no known kind, a word that is not text - and is
// empty when it breaks nothing.
//
// A word that is not UTF-8 is the one a reader would never notice:
// encoding/json swaps the byte for U+FFFD and returns no error, so the document
// would say something the tool never said.
func (o Outcome) Breach() string {
	words := append([]string{}, o.Notes...)
	for _, c := range o.Checks {
		if !c.Status.Valid() {
			return fmt.Sprintf("the check %q has the status %q", c.ID, c.Status)
		}
		words = append(words, c.ID, c.Summary)
	}
	for _, b := range o.View {
		if !slices.Contains(BlockKinds, b.Kind) {
			return fmt.Sprintf("the block %q is of the kind %q", b.Title, b.Kind)
		}
		words = append(words, b.Title, b.Body, b.Language)
		for _, f := range b.Fields {
			if f.Status != "" && !f.Status.Valid() {
				return fmt.Sprintf("the row %q has the status %q", f.Label, f.Status)
			}
			words = append(words, f.Label, f.Value, f.Note)
		}
	}
	for _, w := range words {
		if !utf8.ValidString(w) {
			return fmt.Sprintf("it carries bytes that are not text: %q", w)
		}
	}
	return ""
}

// Check is one judgement.
type Check struct {
	// ID names the check within its tool. Public: a script reads it.
	ID string
	// Status is one of the four (inviolable rule 20).
	Status status.Status
	// Summary is the sentence a person reads.
	Summary string
}

// BlockKind is a kind of block. The list is closed, because every surface
// draws every kind: a new one is a decision and a drawing in each.
type BlockKind string

// The kinds of block.
const (
	// Fields is a table of labels and values.
	Fields BlockKind = "fields"
	// Code is text shown exactly, in a monospaced face, to be read or copied.
	Code BlockKind = "code"
	// Text is a paragraph.
	Text BlockKind = "text"
)

// BlockKinds is every kind of block.
var BlockKinds = []BlockKind{Fields, Code, Text}

// Block is one part of what a person is shown.
type Block struct {
	Kind  BlockKind
	Title string
	// Fields are the rows of a Fields block.
	Fields []Field
	// Language says what a Code block holds - "json" or "text".
	Language string
	// Body is the text of a Code or a Text block.
	Body string
}

// Field is one row of a Fields block.
type Field struct {
	Label string
	Value string
	// Note is said beside the value, for example how long ago a time was.
	Note string
	// Status marks the row when it carries a judgement, and is empty when it
	// carries a fact.
	Status status.Status
}

// Refusal is a tool saying its input is not something it can read. The
// command line ends with exit code 3, as for any input it cannot use (ADR141
// point 6).
//
// The reason never quotes the input - it says where, by part and position -
// because the input may be a credential and a message is copied into tickets.
type Refusal struct {
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

// SortChecks puts the worst status first (the order of status.All) and,
// within a status, keeps the order a tool lists its check ids in - one rule
// for every tool, so two tools never list their findings two ways. A check
// whose id is not in order goes last within its status.
func SortChecks(checks []Check, order []string) []Check {
	rank := func(c Check) (int, int) {
		severity := len(status.All)
		for i, s := range status.All {
			if s == c.Status {
				severity = i
			}
		}
		for i, id := range order {
			if id == c.ID {
				return severity, i
			}
		}
		return severity, len(order)
	}
	sort.SliceStable(checks, func(a, b int) bool {
		sa, oa := rank(checks[a])
		sb, ob := rank(checks[b])
		return sa < sb || sa == sb && oa < ob
	})
	return checks
}

// AsText is s with every byte that is not text spelled out as \x80, and
// everything else exactly as it is. Whatever a tool or the report says goes
// through it, wherever the words came from outside.
//
// ONE SPELLING, IN ONE PLACE, because several surfaces have to say the same
// thing about the same byte. encoding/json swaps such a byte for U+FFFD and
// returns no error, so a --json document would name a value nobody has while
// the terminal, in the same run, shows what is really there.
//
// IT IS NARROWER THAN WHAT A TERMINAL NEEDS, on purpose. A terminal acts on an
// escape sequence or a bidirectional override, so the renderer defuses those as
// well. A reader of JSON gets them back as the characters that were there.
func AsText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
