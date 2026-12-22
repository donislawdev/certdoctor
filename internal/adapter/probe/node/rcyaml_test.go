package node

import (
	"strings"
	"testing"
)

// THE TOP OF A YAML FILE IS READ A KEY TO A LINE, and a value in a form this
// reader does not take is a sentence - but only for a key it was asked for.
func TestTopOfReadsOneWordToAKey(t *testing.T) {
	for text, want := range map[string]string{
		"cafile: /etc/ssl/corp.pem":                       "/etc/ssl/corp.pem",
		"cafile: /etc/ssl/corp.pem # ours":                "/etc/ssl/corp.pem",
		"cafile: /etc/ssl/a#b.pem":                        "/etc/ssl/a#b.pem",
		"cafile:":                                         "",
		"cafile: # nothing":                               "",
		`cafile: "C:\\certs\\corp.pem"`:                   `C:\certs\corp.pem`,
		`cafile: "/etc/ssl/corp.pem" # ours`:              "/etc/ssl/corp.pem",
		"cafile: '/etc/it''s.pem'":                        "/etc/it's.pem",
		`"cafile" : a`:                                    "a",
		"'cafile': a":                                     "a",
		string(byteOrderMark) + "cafile: a\r\n":           "a",
		"---\n# ours\n\nother:\n  - x\n  y: z\ncafile: a": "a",
		"other:\n- x\ncafile: a":                          "a",
		"other: [a, b]\ncafile: a":                        "a",
	} {
		top, why := topOf("f.yaml", text, "cafile")
		if v, _ := top.scalars.own("cafile"); why != "" || v.value != want {
			t.Errorf("%q gave %v (%q), want %q", text, v.value, why, want)
		}
	}
	top, _ := topOf("f.yaml", "other:\n  a: b\n- c\nstrictSsl: \"false\"\nplain: x", "strictSsl", "plain")
	if top.bodies["other"] != "  a: b\n- c\n" || !top.keys["other"] || !top.quoted["strictSsl"] || top.quoted["plain"] {
		t.Errorf("the rest of the top is %+v", top)
	}
}

func TestTopOfSaysWhatItDoesNotRead(t *testing.T) {
	for text, says := range map[string]string{
		"cafile: \xff":                   "it is not UTF-8 text",
		"{cafile: a}":                    "holds a line this program does not read",
		"  cafile: a":                    "holds a line this program does not read",
		"cafile: a\ncafile: b":           "holds cafile twice",
		"cafile:\n  a":                   "is written over more than one line",
		"cafile: a\n  b":                 "is written over more than one line",
		"cafile: |\n  a":                 "is written in a form this program does not read",
		"cafile: *alias":                 "is written in a form this program does not read",
		"cafile: a: b":                   "is written in a form this program does not read",
		`cafile: "a\qb"`:                 "is written in a form this program does not read",
		`cafile: "a" b`:                  "is written in a form this program does not read",
		"cafile: 'a":                     "is written in a form this program does not read",
		"cafile: 'a' b":                  "is written in a form this program does not read",
		"other: x\n? cafile\n: a":        "holds a line this program does not read",
		"cafile: a\n\"caf\\u0069le\": b": "holds a line this program does not read",
	} {
		if _, why := topOf("f.yaml", text, "cafile"); !strings.Contains(why, says) {
			t.Errorf("%q says %q, want %q", text, why, says)
		}
	}
}

// ONE LINE OF A .yarnrc IS TWO WORDS OR IT IS NOT READ - lockfile/parse.js.
func TestYarnrcPairReadsAKeyAndAValue(t *testing.T) {
	for line, want := range map[string]any{
		"cafile a.pem":     "a.pem",
		`cafile "a b"`:     "a b",
		`"cafile": "a"`:    "a",
		"cafile true":      true,
		"cafile false # x": false,
		"cafile 0":         0.0,
		"cafile 8080":      8080.0,
	} {
		key, value, ok := yarnrcPair(line)
		if !ok || key != "cafile" || value != want {
			t.Errorf("%q read as %q %v (%v), want %v", line, key, value, ok, want)
		}
	}
	for _, line := range []string{"cafile", "  cafile a", "cafile a b", "cafile trueish", "cafile 80x", "cafile _a",
		`cafile "a\qb"`, `"a\qb" c`, "true a", "cafile:"} {
		if key, value, ok := yarnrcPair(line); ok {
			t.Errorf("%q read as %q %v, want nothing", line, key, value)
		}
	}
}

// A YARN_ VARIABLE NAMES A SETTING IN CAMEL CASE.
func TestCamelIsTheSettingAVariableNames(t *testing.T) {
	for rest, want := range map[string]string{"HTTPS_CA_FILE_PATH": "httpsCaFilePath", "ignore_path": "ignorePath",
		"CAFILE": "cafile", "A__B": "aB"} {
		if got := camel(rest); got != want {
			t.Errorf("%s is %q, want %q", rest, got, want)
		}
	}
}
