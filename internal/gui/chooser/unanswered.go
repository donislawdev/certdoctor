//go:build !windows && !linux && !(darwin && cgo)

package chooser

import "context"

// Ask answers Unanswered on a system this package knows no folder window of,
// and on macOS when it is built without C, so whoever asked asks another way.
// The window is released for neither.
func Ask(context.Context, Question) Answer { return Answer{Unanswered: true} }
