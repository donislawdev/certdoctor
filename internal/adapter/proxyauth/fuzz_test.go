package proxyauth

import (
	"strings"
	"testing"
)

// FuzzAProxysAnswerNamesOnlySchemes reads the header a proxy sends when it wants
// to be told who is asking - bytes from a machine nobody here chose.
//
// What it holds: a way of authenticating is one word, and nothing the proxy
// wrote after that word travels as part of it. The name is printed whatever
// --redact says, the realm is not, so a realm that slipped into the name would
// be free text a masked report prints.
func FuzzAProxysAnswerNamesOnlySchemes(f *testing.F) {
	for _, seed := range []string{
		`Basic realm="corp, proxy"`,
		`Negotiate, NTLM, Basic realm="a \"quoted\" name", charset="UTF-8"`,
		`Digest realm=plain, qop="auth,auth-int", nonce="abc="`,
		`Basic`, ``, `,`, `=`, `"`, "Basic\trealm=\"x", `realm="alone"`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		for _, scheme := range schemesOf([]string{header}) {
			if scheme.Scheme == "" || strings.ContainsAny(scheme.Scheme, " \t") {
				t.Fatalf("%q names a scheme %q, want one word", header, scheme.Scheme)
			}
			if !strings.Contains(header, scheme.Scheme) {
				t.Fatalf("%q names a scheme it never said, %q", header, scheme.Scheme)
			}
		}
	})
}
