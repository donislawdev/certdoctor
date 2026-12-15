package probe

import (
	"net/url"
	"strings"
	"testing"
)

// THE URL IS SPELLED AS requests PREPARES IT AND COMPARES IT - ADR169. pip's
// trusted-host is a prefix of this string, so a wrong spelling here is a
// switched-off check missed or one reported where there is none.
func TestTargetOfSpellsTheURLAsRequestsDoes(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com":                "https://example.com/",
		"https://EXAMPLE.com/Simple/Pkg/":    "https://example.com/simple/pkg/",
		"https://example.com:0443":           "https://example.com:443/",
		"https://example.com:443/":           "https://example.com:443/",
		"https://jdoe:secret@example.com/":   "https://example.com/",
		"https://[2001:DB8::1]:8443/x":       "https://[2001:db8::1]:8443/x",
		"https://[fe80::1%25eth0]/":          "https://[fe80::1%25eth0]/",
		"https://example.com/a%2Fb?q=1#frag": "https://example.com/a%2fb",
	} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		got := TargetOf(parsed, true)
		if got.URL != want || !got.Addressed {
			t.Errorf("%s: got %+v, want the URL %q", raw, got, want)
		}
		if strings.Contains(got.URL, "secret") {
			t.Errorf("%s: user info reached the URL: %q", raw, got.URL)
		}
	}
}

// ONLY ASCII LETTERS ARE LOWERED - Python's str.lower of an ASCII string, and
// the host is ASCII by the time it gets here. The canary is a rule that lowers
// more: it would turn the Kelvin sign into k.
func TestAsciiLowerLowersOnlyASCIILetters(t *testing.T) {
	if got := asciiLower("ABC-xyz-\xe2\x84\xaa-%2F"); got != "abc-xyz-\xe2\x84\xaa-%2f" {
		t.Errorf("got %q", got)
	}
	if canary := strings.ToLower("\xe2\x84\xaa"); canary == asciiLower("\xe2\x84\xaa") {
		t.Error("the canary lowered nothing more than asciiLower does, so this test measures nothing")
	}
}
