//go:build !darwin && cgo

package main

import (
	"context"

	"github.com/donislawdev/certdoctor/internal/gui/chooser"
)

// askSystem asks the system's folder window where it is called, beside the
// toolkit's loop (askBeside), so the window goes on drawing behind it.
func askSystem(asked context.Context, question chooser.Question) chooser.Answer {
	return chooser.Ask(asked, question)
}
