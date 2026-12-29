package git

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// FuzzAGitConfigIsReadOrRefusedOnALine reads a git configuration file.
//
// What it holds: a file is read whole or refused on a line it has, and a key
// comes out the way git compares it - the section and the name lower-cased, so
// a setting written as HTTP.SSLVerify is not one this program misses.
func FuzzAGitConfigIsReadOrRefusedOnALine(f *testing.F) {
	for _, seed := range []string{
		"[http]\n\tsslCAInfo = C:/corp/ca.pem ; note\n\tsslVerify = false\n",
		"[http \"https://git.corp.example\"] sslVerify\n", "[HTTP]SSLVERIFY=\"a \\\"b\\\\\" \\\n more\n",
		"\xef\xbb\xbf[a.b]\nc=d\n", "\xef\xbb", "[http", "key = before any section\n", "[a \"b\\", "[]\n", "",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, line, err := parseConfig(data)
		if err != nil {
			if len(entries) > 0 || line < 1 || line > bytes.Count(data, []byte("\n"))+1 {
				t.Fatalf("%q was refused on line %d with %d entries", data, line, len(entries))
			}
			return
		}
		for _, e := range entries {
			if !strings.Contains(e.key, ".") {
				continue // before any section, where git reads it too and it means nothing
			}
			section, _, name, _ := splitKey(e.key)
			if name == "" || section != strings.ToLower(section) || name != strings.ToLower(name) {
				t.Fatalf("%q holds the key %q", data, e.key)
			}
		}
	})
}

// FuzzABundleGitOnSchannelReads reads a CA file the way curl on Schannel does.
//
// What it holds: the answer is certificates or a reason, never both, and what
// comes back was in the file.
func FuzzABundleGitOnSchannelReads(f *testing.F) {
	for _, seed := range []string{
		schannelBegin + "\nMIIB\n-----END CERTIFICATE-----\n", schannelBegin + "\n", schannelBegin, schannelBegin + "x",
		"text before\n" + schannelBegin + "\r\n\r\n-----END CERTIFICATE-----", "",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, bundle []byte) {
		loaded, refused := schannelReads(bundle)
		if refused != "" && len(loaded) > 0 {
			t.Fatalf("%q was refused (%s) and loaded %q", bundle, refused, loaded)
		}
		for _, block := range bytes.SplitAfter(loaded, []byte(schannelEnd+"\n")) {
			if !bytes.Contains(bundle, bytes.TrimSuffix(block, []byte("\n"))) {
				t.Fatalf("%q was read out of %q", block, bundle)
			}
		}
	})
}

// FuzzAProxyForSomeAddressesIsMatchedAndNamed matches the URL of an
// [http "<url>"] section against the address of a run.
//
// What it holds: a section taken as certain is for this very host, and the name
// it gets in the report has no user and no password of the URL.
func FuzzAProxyForSomeAddressesIsMatchedAndNamed(f *testing.F) {
	for _, seed := range []string{
		"https://git.corp.example", "https://*.corp.example/", "https://jdoe:hunter2@git.corp.example", "https://git.corp.example:0443",
		"https://git.corp.example:port", "https://git.corp.example/a@b", "HTTPS://GIT.CORP.EXAMPLE", "git.corp.example", "https://%zz", "u:p@x://", "",
	} {
		f.Add(seed)
	}
	wanted, err := url.Parse("https://git.corp.example/")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, scope string) {
		setting := proxySetting{scope: scope}
		length, applies, certain := setting.appliesTo(wanted)
		if applies && certain && scope != "" && (length == 0 || !strings.HasPrefix(strings.ToLower(scope), "https://") ||
			strings.Contains(scope, "@")) {
			t.Fatalf("%q was taken for the address, %d of its host", scope, length)
		}
		if name := setting.name(); strings.Contains(name, "@") || !strings.HasSuffix(name, ".proxy") {
			t.Fatalf("%q is named %q", scope, name)
		}
	})
}
