package pac

import (
	"slices"
	"strings"
	"testing"
)

// FuzzAScriptsAnswerIsReadTheSameTwice reads what a script somebody else wrote
// returned from FindProxyForURL.
//
// What it holds: every entry says what kind it is, no entry swallows the one
// after it, and an answer written back out reads the same - which is what the
// report relies on when it prints the entries instead of the answer.
func FuzzAScriptsAnswerIsReadTheSameTwice(f *testing.F) {
	for _, seed := range []string{
		"DIRECT", "PROXY proxy.corp.example:8080; DIRECT", "SOCKS5 [::1]:1080;;HTTPS p.example:443",
		"proxy  spaced.example:80 ;", "", ";", " ", "PROXY", "null", "PROXY a;b PROXY c",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, answer string) {
		read := ParseDirectives(answer)
		written := make([]string, 0, len(read))
		for _, d := range read {
			if d.Kind == "" || strings.Contains(d.Kind+d.Endpoint, ";") {
				t.Fatalf("%q holds an entry without a kind, or two in one: %+v", answer, d)
			}
			written = append(written, d.Kind+" "+d.Endpoint)
		}
		if again := ParseDirectives(strings.Join(written, ";")); !slices.Equal(read, again) {
			t.Fatalf("%q reads as %+v, and written back out as %+v", answer, read, again)
		}
	})
}
