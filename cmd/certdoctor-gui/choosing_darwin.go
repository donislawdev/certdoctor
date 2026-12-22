//go:build darwin && cgo

package main

import (
	"context"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/gui/chooser"
)

// askSystem asks the open panel of macOS on the toolkit's goroutine, which
// there is the main thread, the only one AppKit shows a panel from, and answers
// with what came of it. Called beside the loop (askBeside), which waits for it.
// The window stands still while the panel is open, as every window on macOS
// does under a panel shown that way.
func askSystem(asked context.Context, question chooser.Question) chooser.Answer {
	var answer chooser.Answer
	fyne.DoAndWait(func() { answer = chooser.Ask(asked, question) })
	return answer
}
