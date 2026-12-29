package curl

import (
	"bytes"
	"fmt"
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

// FuzzTheProxyOfACurlConfigStandsInIt reads a person's .curlrc for the proxy it
// names.
//
// What it holds: a proxy or a list of exceptions this program hands on stands in
// the file, a line it could not settle is one the file has, and the sentence
// about it never quotes the line, which may hold a password.
func FuzzTheProxyOfACurlConfigStandsInIt(f *testing.F) {
	for _, seed := range []string{
		"proxy = \"http://u:p@proxy.example:8080\"\n", "-x proxy.example\n", "-xproxy.example\n", "socks5 = proxy.example\nnoproxy = a\n",
		"silent\n--proxy=\n", "proxy = 'x'\n", "proxy = \"a\\tb\\\"c\\\\\"\n", "retry = 3\nproxy = x\n", "config = x\n", "expand-proxy = x\n", "-sx y\n", "",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		said := proxiesIn(data)
		if said.why != "" {
			line := 0
			if _, err := fmt.Sscanf(said.why, "line %d of it", &line); err != nil || line < 1 || line > bytes.Count(data, []byte("\n"))+1 {
				t.Fatalf("%q was refused with %q", data, said.why)
			}
			if long := bytes.TrimSpace(bytes.Split(data, []byte("\n"))[line-1]); len(long) > 60 && strings.Contains(said.why, string(long)) {
				t.Fatalf("the line came out in %q", said.why)
			}
			return
		}
		if bytes.ContainsRune(data, '\\') {
			return // a letter after a backslash is another one than the file has
		}
		for _, found := range []optionSet{said.proxy, said.except} {
			if !bytes.Contains(data, []byte(strings.TrimPrefix(found.value, proxyOptions[found.option]))) {
				t.Fatalf("%q gave %s = %q", data, found.option, found.value)
			}
		}
	})
}
