package curl

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// blankOrSeparator is what curl passes over around an option's name.
const blankOrSeparator = " \t\v\f\r=:"

// FuzzTheLineThatSwitchesTheCheckOffIsThere reads a person's .curlrc.
//
// What it holds: a line this program names is a line of the file, and when it
// says for certain that curl checks nothing, that line holds the switch and
// nothing else. A report that sends somebody to the wrong line of their own file
// is wrong about the one thing they can check. Without certainty the line may
// hold a shortened name, which older releases of curl take.
func FuzzTheLineThatSwitchesTheCheckOffIsThere(f *testing.F) {
	for _, seed := range []string{
		"insecure\n", "-k\n", "--insecure # note\n", "silent\ninsecure\nno-insecure\n", "-sk\n",
		"# insecure\n", "insecure = \"yes\"\n", "user-agent = \"insecure\"\n", "next\ninsecure\n",
		"config = other\n-k\n", "insecure\x00\n", "\x1ainsecure\n", "\xef\xbb\xbfinsecure\n", "insec\n", "",
	} {
		f.Add([]byte(seed))
	}
	switches := []string{"insecure", "--insecure", "-k"}
	f.Fuzz(func(t *testing.T, data []byte) {
		line, certain := insecureLine(data)
		lines := bytes.Split(data, []byte("\n"))
		if line < 0 || line > len(lines) || certain && line == 0 {
			t.Fatalf("line %d of %d in %q", line, len(lines), data)
		}
		if certain && !slices.Contains(switches, strings.Trim(string(lines[line-1]), blankOrSeparator)) {
			t.Fatalf("line %d of %q is not the switch on its own", line, data)
		}
	})
}
