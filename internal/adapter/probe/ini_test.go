package probe

import (
	"strings"
	"testing"
)

// A FILE IS READ THE WAY configparser READS IT, or it is a sentence naming the
// line - each case put to Python 3.14's own parser 2026-12-23.
func TestASettingsFileIsReadAsPythonReadsIt(t *testing.T) {
	for _, c := range []struct{ name, text, section, key, value, says string }{
		{name: "a value", text: "[a]\nkey = one two \n", section: "a", key: "key", value: "one two"},
		{name: "a colon, and no space", text: "[a]\nkey:one=two\n", section: "a", key: "key", value: "one=two"},
		{name: "a key in capitals", text: "[a]\nKEY = one\n", section: "a", key: "key", value: "one"},
		{name: "a value over two lines", text: "[a]\nkey = one\n  two\n", section: "a", key: "key", value: "one\ntwo"},
		{name: "an indented comment does not end it", text: "[a]\nkey = one\n  # note\n  two\n", section: "a", key: "key", value: "one\ntwo"},
		{name: "a sign after a value belongs to it", text: "[a]\nkey = one # two\n", section: "a", key: "key", value: "one # two"},
		{name: "comments and empty lines", text: "; x\n\n[a]\n# y\nkey = one\n", section: "a", key: "key", value: "one"},
		{name: "a file from Windows", text: "[a]\r\nkey = one\r\n", section: "a", key: "key", value: "one"},
		{name: "what every section has", text: "[DEFAULT]\nkey = one\n[a]\nother = x\n", section: "a", key: "key", value: "one"},
		{name: "that section twice", text: "[DEFAULT]\nkey = one\n[DEFAULT]\nmore = x\n[a]\n", section: "a", key: "more", value: "x"},
		{name: "a line under no section", text: "key = one\n", says: "x.ini holds a line this program does not read, line 1"},
		{name: "a line with no value", text: "[a]\nkey = one\nlonely\n", says: "x.ini holds a line this program does not read, line 3"},
		{name: "a value with no key", text: "[a]\n= one\n", says: "x.ini holds a line this program does not read, line 2"},
		{name: "a section twice", text: "[a]\n[a]\n", says: "x.ini holds a section twice, the second on line 2"},
		{name: "a key twice", text: "[a]\nkey = 1\nKey = 2\n", says: "x.ini holds a key twice in one section, the second on line 3"},
		{name: "not UTF-8", text: "[a]\nkey = \xff\n", says: "x.ini is not UTF-8 text"},
	} {
		t.Run(c.name, func(t *testing.T) {
			file, why := ReadINI("x.ini", c.text)
			if c.says != "" {
				if !strings.Contains(why, c.says) {
					t.Fatalf("got %q, want it to say %q", why, c.says)
				}
				return
			}
			if value, set := file.Value(c.section, c.key); why != "" || !set || value != c.value {
				t.Errorf("got %q (%v, %q), want %q", value, set, why, c.value)
			}
		})
	}
	file, _ := ReadINI("x.ini", "[DEFAULT]\nkey = one\n[a]\n")
	for _, section := range []string{"b", "DEFAULT"} {
		if value, set := file.Value(section, "key"); set {
			t.Errorf("section %s, which is no section of its own, holds %q", section, value)
		}
	}
	if value, set := file.Value("a", "gone"); set {
		t.Errorf("a key nobody wrote holds %q", value)
	}
}

// A SECRET ON A LINE THIS PROGRAM CANNOT READ STAYS IN ITS FILE - inviolable
// rule 17.
func TestAnUnreadLineIsNamedAndNeverQuoted(t *testing.T) {
	for _, text := range []string{"hunter2\n", "[a]\nhunter2\n", "[a]\nhunter2 = 1\nhunter2 = 2\n", "[hunter2]\n[hunter2]\n"} {
		if _, why := ReadINI("x.ini", text); why == "" || strings.Contains(why, "hunter2") {
			t.Errorf("%q came out as %q", text, why)
		}
	}
}
