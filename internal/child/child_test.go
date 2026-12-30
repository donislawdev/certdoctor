package child

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/switches"
)

// TestCappedKeepsWhatFitsAndSaysThereWasMore - nothing is refused, so a child
// writing more than is kept ends as it would have.
func TestCappedKeepsWhatFitsAndSaysThereWasMore(t *testing.T) {
	for _, c := range []struct {
		limit  int
		writes []string
		kept   string
		over   bool
	}{
		{5, []string{"abc"}, "abc", false},
		{5, []string{"abc", "de"}, "abcde", false},
		{5, []string{"abc", "def"}, "abcde", true},
		{5, []string{"abcdef", "gh"}, "abcde", true},
		{0, []string{"a"}, "", true},
		{5, nil, "", false},
	} {
		c2 := NewCapped(c.limit)
		for _, w := range c.writes {
			if n, err := c2.Write([]byte(w)); n != len(w) || err != nil {
				t.Errorf("limit %d: writing %q answered %d, %v - a write is never refused", c.limit, w, n, err)
			}
		}
		if string(c2.Bytes()) != c.kept || c2.Over() != c.over {
			t.Errorf("limit %d, writes %q: kept %q over %v, want %q over %v", c.limit, c.writes, c2.Bytes(), c2.Over(), c.kept, c.over)
		}
	}
}

// TestNoMoreIsKeptThanCanBeHandedBack holds the bound on a run's output to the
// command line's bound on a saved report: a report that was kept is one that
// certdoctor --from is handed later, and keeping more would give a report
// nothing could be done with.
func TestNoMoreIsKeptThanCanBeHandedBack(t *testing.T) {
	if MaxDocument > switches.MaxReport {
		t.Errorf("%d bytes of a run are kept and --from reads %d", MaxDocument, switches.MaxReport)
	}
	if MaxDocument < 1<<20 {
		t.Errorf("%d bytes of a run are kept, less than a report of a machine with many stores", MaxDocument)
	}
}
