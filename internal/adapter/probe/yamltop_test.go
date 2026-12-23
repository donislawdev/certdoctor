package probe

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
		"cafile: /etc/ssl/a#b.pem\t# ours":                "/etc/ssl/a#b.pem",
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
		top, why := TopOfYAML("f.yaml", text, "cafile")
		if v, _ := top.Word("cafile"); why != "" || v.Value != want {
			t.Errorf("%q gave %v (%q), want %q", text, v.Value, why, want)
		}
	}
	top, _ := TopOfYAML("f.yaml", "other:\n  a: b\n- c\nstrictSsl: \"false\"\nplain: x", "strictSsl", "plain")
	strict, _ := top.Word("strictSsl")
	plain, _ := top.Word("plain")
	if top.Bodies["other"] != "  a: b\n- c\n" || !top.Keys["other"] || !strict.Quoted || plain.Quoted {
		t.Errorf("the rest of the top is %+v", top)
	}
	if word, held := top.Word("other"); held {
		t.Errorf("a key nobody asked for was handed on as %+v", word)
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
		"cafile: 'a'# b":                 "is written in a form this program does not read",
		"other: x\n? cafile\n: a":        "holds a line this program does not read",
		"cafile: a\n\"caf\\u0069le\": b": "holds a line this program does not read",
	} {
		if _, why := TopOfYAML("f.yaml", text, "cafile"); !strings.Contains(why, says) {
			t.Errorf("%q says %q, want %q", text, why, says)
		}
	}
}

// THE COMMENT AFTER A VALUE IS HANDED ON - Conda reads one there.
func TestTopOfYAMLHandsOnTheCommentAfterAValue(t *testing.T) {
	for text, want := range map[string]string{
		"cafile: a #!final":     "#!final",
		"cafile: 'a' #!final":   "#!final",
		`cafile: "a"	# ours`:    "# ours",
		"cafile: # nothing":     "# nothing",
		"cafile: a#b":           "",
		"# above\ncafile: a":    "",
		"cafile: a\n# below":    "",
		"cafile: a # one # two": "# one # two",
	} {
		top, why := TopOfYAML("f.yaml", text, "cafile")
		if v, _ := top.Word("cafile"); why != "" || v.Note != want {
			t.Errorf("%q has the comment %q (%q), want %q", text, v.Note, why, want)
		}
	}
}

// A LINE THAT IS NOT READ IS NAMED BY ITS NUMBER. The file holds tokens and
// passwords as well, and the sentence reaches the report - inviolable rule 17.
// The canary is a line that is one.
func TestALineTopOfYAMLDoesNotReadIsNeverQuoted(t *testing.T) {
	const secret = "s3cret"
	for _, text := range []string{
		"cafile: a\nregistry-token " + secret, "cafile: a\n{npmAuthToken: " + secret + "}", "cafile: 'a' " + secret,
		"cafile: [" + secret + "]", "cafile:\n  " + secret, "- " + secret,
	} {
		_, why := TopOfYAML("f.yaml", text, "cafile")
		if why == "" || strings.Contains(why, secret) {
			t.Errorf("%q is answered with %q, want a sentence without the text of the line", text, why)
		}
	}
	if _, why := TopOfYAML("f.yaml", "a: b\n\n?", "cafile"); !strings.HasSuffix(why, "line 3") {
		t.Errorf("the sentence %q does not name line 3", why)
	}
}
