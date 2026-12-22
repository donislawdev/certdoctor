package handshake

import (
	"bytes"
	"errors"
	"time"

	core "github.com/donislawdev/certdoctor/internal/core/handshake"
)

// WHAT CAME BACK INSTEAD OF A HANDSHAKE - ADR181. The two places that touch the
// connection and the library's error, listening and notTLS, are in handshake.go,
// because this is not a file of the dial allowlist.

// likeHTTP says the five bytes the library kept start an HTTP response.
//
// MEASURED 2026-12-22 by sending a client hello to port 80 of nginx 1.30.9,
// httpd 2.4.72, Caddy 2.11.9, squid 7.7, Node 26 and Python 3.14: every one of
// them answered "HTTP/". The two spellings of a page are for a server that takes
// the hello for an HTTP/0.9 request and answers with no status line, which
// Python's http.server does for a request line it cannot read
// (send_response_only in Lib/http/server.py, 3.14).
func likeHTTP(first [5]byte) bool {
	for _, start := range []string{"HTTP/", "<html", "<!doc"} {
		if bytes.EqualFold(first[:], []byte(start)) {
			return true
		}
	}
	return false
}

// orSilent turns a handshake the deadline ended into core.Silent when not one
// byte came back, and leaves every other failure as it is.
func orSilent(failed error, heard bool, waited time.Duration) error {
	if !heard && errors.Is(failed, core.ErrTimeout) {
		return core.Silent{Waited: waited}
	}
	return failed
}
