package flow

import (
	"context"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// TestTheTextForATicketIsWhatTheCommandLineWrote - every byte of it when the run
// ended well, and a sentence in every other case, so the clipboard never holds a
// part of a text or nothing at all under the word Copied.
func TestTheTextForATicketIsWhatTheCommandLineWrote(t *testing.T) {
	const page = "**FAIL** - `https://example.com`\n"
	for _, c := range []struct {
		name      string
		p         child.Process
		text, why string
	}{
		{"written", child.Process{Out: []byte(page)}, page, ""},
		{"nothing written", child.Process{Out: []byte(" \n")}, "", words.T(words.SaveEnded)},
		{"more than the window keeps", child.Process{Out: []byte(page), OutTooLong: true}, "", words.T(words.SaveEnded)},
		{"refused", child.Process{Code: 3, Printed: []byte("certdoctor: the report is another program's\n")}, "",
			"The report is another program's."},
		{"stopped at its deadline", child.Process{Code: 1, Out: []byte(page), Stopped: context.DeadlineExceeded}, "", "stopped it"},
		{"not there", child.Process{Program: "certdoctor", Missing: true}, "", "is not there"},
	} {
		text, why := Ticket(c.p)
		if text != c.text || !strings.Contains(why, c.why) || (why == "") != (c.why == "") {
			t.Errorf("%s: the text %q and the reason %q, want %q and %q", c.name, text, why, c.text, c.why)
		}
	}
}
