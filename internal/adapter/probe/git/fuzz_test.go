package git

import (
	"bytes"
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
