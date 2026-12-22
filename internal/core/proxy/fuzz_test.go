package proxy

import (
	"strings"
	"testing"
)

// FuzzAListOfServersHoldsAddressesAndNoCredentials reads the proxy list Windows
// keeps, and the same grammar wherever a script or a variable uses it.
//
// What it holds is inviolable rule 17 at the place the text is read: whatever
// stood before an "@" is cut off here, so no later step can print it.
func FuzzAListOfServersHoldsAddressesAndNoCredentials(f *testing.F) {
	for _, seed := range []string{
		"proxy.corp.example:8080", "http=http://p.example:80;https=q.example:443",
		"http://user:pass@p.example:8080/path?a=b", "socks=[::1]:1080 other.example",
		"http=", "=", "://", "@", "a@b@c:1", "https=//@/", "\t;\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, list string) {
		for _, s := range ParseServerList(list) {
			if s.Address == "" || strings.ContainsAny(s.Address, "@/?#; \t\r\n") {
				t.Fatalf("%q holds the address %q", list, s.Address)
			}
		}
	})
}

// FuzzWhatMacOSSaysAboutProxies reads the text of "scutil --proxy" and builds
// from it what the report says about the system's proxy. Whatever comes out was
// on one line of what went in.
func FuzzWhatMacOSSaysAboutProxies(f *testing.F) {
	for _, seed := range []string{
		"<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n",
		"<dictionary> {\n  HTTPSEnable : 1\n  HTTPSPort : 8080\n  HTTPSProxy : p.example\n  ProxyAutoConfigEnable : 1\n}\n",
		"}\n}\n<array> {", "a : {\n b : <array> {\n", ":", "{", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		out := ParseSCUtil(text)
		for key, value := range out.Scalars {
			requireOneTrimmedLine(t, text, key)
			requireOneTrimmedLine(t, text, value)
		}
		for key, values := range out.Arrays {
			requireOneTrimmedLine(t, text, key)
			for _, value := range values {
				requireOneTrimmedLine(t, text, value)
			}
		}
		_ = LensFromSCUtil(out)
	})
}

func requireOneTrimmedLine(t *testing.T, text, value string) {
	t.Helper()
	if value != strings.TrimSpace(value) || strings.Contains(value, "\n") || !strings.Contains(text, value) {
		t.Fatalf("%q was read out of %q", value, text)
	}
}
