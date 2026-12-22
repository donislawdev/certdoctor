package report

import "fmt"

// Within is how long something was waited for before it was given up on, in the
// words a sentence uses: "within 10 s".
//
// ROUNDED DOWN, because it stands beside a silence and says "at least this
// long". A wait nobody measured, and one shorter than a millisecond, is the
// deadline and not a number.
//
// IT LIVES HERE BECAUSE TWO LAYERS SAY IT - a connection nobody answered in L3
// and a handshake nobody answered in L4 - and one report must not measure the
// same silence in two ways.
func Within(ms int64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("within %d s", ms/1000)
	case ms > 0:
		return fmt.Sprintf("within %d ms", ms)
	}
	return "before the deadline"
}
