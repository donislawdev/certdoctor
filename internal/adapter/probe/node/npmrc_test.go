package node

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// iniOf is the top of a file as decodeIni reads it, key=value in order, so a
// case states what ini would hold without building the values by hand.
func iniOf(t *testing.T, text string) ([]string, string) {
	t.Helper()
	top, why := decodeIni(text)
	var got []string
	for _, e := range top.entries {
		got = append(got, e.key+"="+describe(e.value))
	}
	return got, why
}

// describe spells a value the way the cases below write it.
func describe(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case string:
		return `"` + v + `"`
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, describe(item))
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	return fmt.Sprint(value)
}

// THE TOP OF A FILE AS ini 7 DECODES IT - lib/ini.js, decode and unsafe, the
// rules npmrc.go's reader copies. Each case is one rule, written as the line a
// person would put in .npmrc.
func TestDecodeIniReadsTheTopAsIniDoes(t *testing.T) {
	lineSep := string(lineSeparator)
	cases := []struct {
		name, text string
		want       []string
	}{
		{"a key and a value", "cafile=/etc/ssl/corp.pem", []string{`cafile="/etc/ssl/corp.pem"`}},
		{"spaces around both", "  cafile = /etc/ssl/corp.pem  ", []string{`cafile="/etc/ssl/corp.pem"`}},
		{"comments and blank lines", "; one\n# two\n   \n\r\nca=x", []string{`ca="x"`}},
		{"true, false and null", "a=true\nb=false\nc=null\nd", []string{"a=true", "b=false", "c=null", "d=true"}},
		{"a key with no value is true", "strict-ssl", []string{"strict-ssl=true"}},
		{"an empty value", "strict-ssl=", []string{`strict-ssl=""`}},
		{"the last value in the first place", "ca=a\ncafile=b\nca=c", []string{`ca="c"`, `cafile="b"`}},
		{"[] gathers a list", "ca[]=a\nca[]=b", []string{`ca=["a" "b"]`}},
		{"[] after a value makes a list of both", "ca=a\nca[]=b", []string{`ca=["a" "b"]`}},
		{"a list takes a value without []", "ca[]=a\nca=b", []string{`ca=["a" "b"]`}},
		{"[] alone is a key", "[]=x", []string{`[]="x"`}},
		{"__proto__ is skipped", "__proto__=x\nca=y", []string{`ca="y"`}},
		{"double quotes are JSON", `ca="a\nb"`, []string{"ca=\"a\nb\""}},
		{"single quotes come off", "ca='a;b'", []string{`ca="a;b"`}},
		{"a quoted value that is not JSON stays", `ca="a\qb"`, []string{`ca=""a\qb""`}},
		{"a quoted word true is true", `strict-ssl="false"`, []string{"strict-ssl=false"}},
		{"a value ends at ; or #", "ca=a ; note\ncafile=b#c", []string{`ca="a"`, `cafile="b"`}},
		{"a backslash escapes ; # and itself", `ca=a\;b\#c\\d\e\`, []string{`ca="a;b#c\d\e\"`}},
		{"a line starting with = is skipped", "=x\nca=y", []string{`ca="y"`}},
		{"a value across a line separator is skipped", "ca=a" + lineSep + "b\ncafile=c", []string{`cafile="c"`}},
		{"a key that is not text once unquoted", "'1'=x\nca=y", []string{`ca="y"`}},
		{"keys under a section are not the top", "ca=a\n[registry]\ncafile=b", []string{`ca="a"`}},
		{"a bracket with words after it is a key", "[a]x\n[b", []string{`[a]x=true`, `[b=true`}},
		{"a byte order mark comes off the first key", string(byteOrderMark) + "ca=x", []string{`ca="x"`}},
		{"a section of another name after a spaced one", "[a] \n[b]\nca=x", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := iniOf(t, c.text)
			if why != "" || !slices.Equal(got, c.want) {
				t.Errorf("read %q as %q (%q), want %q", c.text, got, why, c.want)
			}
		})
	}
}

// A FILE THIS PROGRAM CANNOT READ AS npm WOULD IS SAID, not read as it was not
// written: text that is not UTF-8, a section taking the place of one of npm's
// keys, and a header ini 3 reads as a key above one of them.
func TestDecodeIniSaysWhatItCannotRead(t *testing.T) {
	cases := []struct{ name, text, says string }{
		{"not UTF-8", "ca=\xff", "not UTF-8"},
		{"a section named for a key", "[ca]\nx=y", "takes the place of the key ca"},
		{"a dotted section named for a key", "[cafile.corp]\nx=y", "takes the place of the key cafile"},
		{"a quoted section named for a key", "[\"strict-ssl\"]\nx=y", "takes the place of the key strict-ssl"},
		{"a spaced header above a key", "[registry] \nstrict-ssl=false", "read such a line differently"},
		{"a spaced header above a gathered key", "[registry] \nca[]=x", "read such a line differently"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, why := iniOf(t, c.text); !strings.Contains(why, c.says) {
				t.Errorf("read %q with %q, want it to say %q", c.text, why, c.says)
			}
		})
	}
	// The canaries: a section of no key's name, one whose name is not text, and
	// keys under a header both releases read as one, are read without a word.
	for _, text := range []string{"[registry]\nx=y", "['1']\nx=y", "[registry]\nstrict-ssl=false", "[a]\n[b] \nca=x"} {
		if _, why := iniOf(t, text); why != "" {
			t.Errorf("the canary failed: %q was refused with %q", text, why)
		}
	}
}

// ${NAME} IS npm's envReplace - env-replace.js of npm 12.2.3. A variable that
// is not set stays as written, and backslashes before it halve.
func TestExpandIsEnvReplace(t *testing.T) {
	lookup := func(name string) (string, bool) {
		value, set := map[string]string{"A": "one", "EMPTY": ""}[name]
		return value, set
	}
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"${A}", "one"},
		{"x${A}y${A}", "xoneyone"},
		{"${EMPTY}", ""},
		{"${UNSET}", "${UNSET}"},
		{`\${A}`, "${A}"},
		{`\\${A}`, `\one`},
		{`\\\${A}`, `\${A}`},
		{"${}", "${}"},
		{"${A", "${A"},
		{"${a$b}", "${a$b}"},
		{"${a?x}", "${a?x}"},
		{"${${A}}", "${one}"},
	}
	for _, c := range cases {
		got, ok := expand(c.in, lookup)
		if !ok || got != c.want {
			t.Errorf("expand(%q) = %q, %v, want %q", c.in, got, ok, c.want)
		}
	}
	// ${NAME?} is the one form releases read differently, so nothing is guessed.
	for _, in := range []string{"${A?}", `\${A?}`, "x${UNSET?}"} {
		if _, ok := expand(in, lookup); ok {
			t.Errorf("expand(%q) gave an answer, and npm 11 and 12 give different ones", in)
		}
	}
}

// JavaScript's trim, not Go's: the byte order mark goes, U+0085 stays.
func TestJsTrimIsJavaScriptsTrim(t *testing.T) {
	emSpace := string(rune(0x2003))
	nextLine := string(rune(0x85))
	cases := map[string]string{
		string(byteOrderMark) + " a" + emSpace:                  "a",
		string(noBreakSpace) + "a" + string(paragraphSeparator): "a",
		nextLine + "a":  nextLine + "a",
		"\t\v\f a \r\n": "a",
	}
	for in, want := range cases {
		if got := jsTrim(in); got != want {
			t.Errorf("jsTrim(%q) = %q, want %q", in, got, want)
		}
	}
}
