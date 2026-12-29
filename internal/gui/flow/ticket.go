package flow

import (
	"bytes"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// Ticket is the text for a ticket that p wrote, or the sentence that says why
// there is none. A run that ended well and wrote nothing made no text either.
func Ticket(p child.Process) (text, why string) {
	if why := notWritten(p); why != "" {
		return "", why
	}
	if p.OutTooLong || len(bytes.TrimSpace(p.Out)) == 0 {
		return "", words.T(words.SaveEnded)
	}
	return string(p.Out), ""
}
