package probe

import (
	"net/url"
	"strconv"
	"strings"
)

// Target is what the trust probes are told about the address being diagnosed.
// It is worked out once at the entry point and handed in, so no probe parses
// the user's URL a second time.
type Target struct {
	// Addressed says the host is an IP address rather than a name - OBS202. A
	// pip on truststore before urllib3 2 cannot open https to an address at all.
	Addressed bool
	// URL is the address a program asks for, spelled the way requests prepares
	// it and lower-cased the way it compares it with what is mounted on a
	// session - ADR169. pip's trusted-host is a prefix of that string.
	//
	// THE SPELLING IS urllib3's, which requests prepares URLs with: the host in
	// its ASCII form and in lower case, an IPv6 address in brackets, the port
	// as a number and only when the URL names one, the path as given and "/"
	// for none, no user info - parse_url and Url.url in src/urllib3/util/url.py
	// of urllib3 2.7.0, and get_adapter in src/requests/sessions.py of requests
	// 2.34.2, both read 2026-12-15 at https://github.com/urllib3/urllib3 and
	// https://github.com/psf/requests - and pip leaves user info out of the URL
	// it sends, MultiDomainBasicAuth in src/pip/_internal/network/auth.py of
	// pip 26.3.1.
	URL string
}

// TargetOf works out what the probes are told about a URL whose host is
// already in its ASCII form. addressed is the entry point's own answer, so the
// rule that decides it stays in one place.
func TargetOf(wire *url.URL, addressed bool) Target {
	host := asciiLower(wire.Hostname())
	if strings.Contains(host, ":") {
		// A zone is written %25 inside a URL, and urllib3 keeps it that way.
		host = "[" + strings.ReplaceAll(host, "%", "%25") + "]"
	}
	if port, err := strconv.Atoi(wire.Port()); err == nil {
		host += ":" + strconv.Itoa(port)
	}
	path := wire.EscapedPath()
	if path == "" {
		path = "/"
	}
	return Target{Addressed: addressed, URL: wire.Scheme + "://" + host + asciiLower(path)}
}

// asciiLower lower-cases the ASCII letters of s and nothing else, as Python's
// str.lower does to an ASCII string. Everything here is ASCII by then: the host
// is in its ASCII form and the path is escaped.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}
