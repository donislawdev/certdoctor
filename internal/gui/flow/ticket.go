package flow

import (
	"bytes"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// Text is what p printed for the clipboard - the text for a ticket, or the setup
// of an AI app - or the sentence that says why there is none. A run that ended well and wrote nothing made no text either.
func Text(p child.Process) (text, why string) {
	if why := notWritten(p); why != "" {
		return "", why
	}
	if p.OutTooLong || len(bytes.TrimSpace(p.Out)) == 0 {
		return "", words.T(words.SaveEnded)
	}
	return string(p.Out), ""
}
