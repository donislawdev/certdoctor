package report

// NotSetSummary is the sentence a finding carries for an environment variable
// that is absent.
//
// IT LIVES IN THE CONTRACT PACKAGE BECAUSE TWO SIDES READ IT - ADR137. L0 writes
// it, and the pages for people print every finding that says only this as one
// name in a single "not set" paragraph instead of as a row of its own. A page
// can drop the sentence only when the sentence is this one, and comparing
// against the same function is what keeps a longer sentence written for an
// absent variable some day from being dropped with it.
//
// The window draws the same paragraph and may not import this package, so it
// holds a copy of notSetWords that a guard keeps equal to this one
// (internal/guard/window_test.go).
func NotSetSummary(name string) string { return name + notSetWords }

// notSetWords are the words after the name.
const notSetWords = " is not set"
