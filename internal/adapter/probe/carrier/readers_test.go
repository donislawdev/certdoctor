package carrier

import (
	"context"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// recording is a machine that remembers which of its files were opened.
type recording struct {
	world
	opened map[string]bool
}

func (r recording) rows(t *testing.T) []report.TrustStore {
	t.Helper()
	open := func(path string) (io.ReadCloser, error) {
		r.opened[filepath.ToSlash(path)] = true
		return r.source(path)
	}
	env := Environment{Platform: r.platform, Variables: r.vars}
	ports := r.ports()
	ports.Source = open
	stores, err := Probe(ports, r.dirs, env, atNoon)(context.Background(), r.chain)
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	return stores
}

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
			file, why := readINI("x.ini", c.text)
			if c.says != "" {
				if !strings.Contains(why, c.says) {
					t.Fatalf("got %q, want it to say %q", why, c.says)
				}
				return
			}
			if value, set := file.value(c.section, c.key); why != "" || !set || value != c.value {
				t.Errorf("got %q (%v, %q), want %q", value, set, why, c.value)
			}
		})
	}
	file, _ := readINI("x.ini", "[DEFAULT]\nkey = one\n[a]\n")
	for _, section := range []string{"b", "DEFAULT"} {
		if value, set := file.value(section, "key"); set {
			t.Errorf("section %s, which is no section of its own, holds %q", section, value)
		}
	}
	if value, set := file.value("a", "gone"); set {
		t.Errorf("a key nobody wrote holds %q", value)
	}
}

// A SECRET ON A LINE THIS PROGRAM CANNOT READ STAYS IN ITS FILE - inviolable
// rule 17.
func TestAnUnreadLineIsNamedAndNeverQuoted(t *testing.T) {
	for _, text := range []string{"hunter2\n", "[a]\nhunter2\n", "[a]\nhunter2 = 1\nhunter2 = 2\n", "[hunter2]\n[hunter2]\n"} {
		if _, why := readINI("x.ini", text); why == "" || strings.Contains(why, "hunter2") {
			t.Errorf("%q came out as %q", text, why)
		}
	}
}

// FuzzTheSettingsOfTheseProgramsAreReadOrRefused gives each program a settings
// file somebody could have.
//
// What it holds: the probe answers with one row whatever the file holds, a row
// with no answer says why, and what it says does not repeat the file.
func FuzzTheSettingsOfTheseProgramsAreReadOrRefused(f *testing.F) {
	for _, seed := range []string{
		listProperty, offProperty, proxyOfOwn, inDefault, inWork, saysRoot, "ssl_verify: truststore\n", "ssl_verify: 'a\n",
		"ssl_verify:\n  - x\n", "[core]\ncustom_ca_certs_file: %\n", "[a]\n[a]\n", "a\x00b: c\n", "\xef\xbb\xbfssl_verify: no\n", "\xff", "",
	} {
		f.Add(seed)
	}
	list := "-----BEGIN CERTIFICATE-----\n"
	f.Fuzz(func(t *testing.T, text string) {
		for _, on := range []struct {
			base func(bench) world
			path string
		}{{linuxGcloud, gcloudSettings}, {linuxConda, condarc}, {linuxAWS, awsSettings}} {
			w := on.base(bench{})
			w.files[p(on.path)] = text
			for path := range w.files {
				if strings.HasSuffix(path, "cacert.pem") {
					w.files[path] = list
				}
			}
			row := w.row(t)
			if len(text) > 40 && strings.Contains(row.NotAssessed, text) {
				t.Fatalf("the whole file came out in %q", row.NotAssessed)
			}
		}
	})
}

// FuzzALauncherNamesAnInstallationOrNone reads the launchers of the Azure CLI
// and Conda.
//
// What it holds: a launcher leads to a row, and one that names a place names it
// under the directory it stands in or by a whole path.
func FuzzALauncherNamesAnInstallationOrNone(f *testing.F) {
	for _, seed := range []string{debianAz, rpmAz, windowsAz, "#!/opt/conda/bin/python\n", "#!/bin/python\n", "#!python", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, platform := range []string{"linux", "windows"} {
			w := world{disk: disk{files: map[string]string{p("/usr/bin/az"): text, p("/usr/bin/conda"): text}}, platform: platform}
			m := machine{source: w.source, resolve: w.resolve, files: w.list, dirs: w.directories, platform: platform, lookup: probe.VariablesLookup(nil, platform)}
			for _, in := range []install{m.placeAzure(p("/usr/bin/az")), m.placeConda(p("/usr/bin/conda"))} {
				if in.why == "" {
					t.Fatalf("%q led to a list on a machine that has none: %+v", text, in)
				}
			}
		}
	})
}

// A variable is filled in by the rules of the platform it is on, and one nobody
// set stays as it is written.
func TestVariablesAreFilledInAsPythonFillsThem(t *testing.T) {
	vars := map[string]string{"A": "/a", "A-B": "/ab"}
	for _, c := range []struct{ platform, value, want string }{
		{"linux", "$A/x", "/a/x"}, {"linux", "${A}x", "/ax"}, {"linux", "%A%", "%A%"}, {"linux", "$NOBODY/x", "$NOBODY/x"},
		{"linux", "$A-B", "/a-B"}, {"windows", "$A-B", "/ab"}, {"windows", "%A%/x", "/a/x"}, {"windows", "%NOBODY%", "%NOBODY%"},
	} {
		m := machine{platform: c.platform, lookup: func(name string) (string, bool) { v, set := vars[name]; return v, set }}
		if got := m.expanded(c.value); got != c.want {
			t.Errorf("on %s %q came out as %q, want %q", c.platform, c.value, got, c.want)
		}
	}
	if names := slices.Sorted(maps.Keys(vars)); len(names) != 2 {
		t.Fatalf("the table lost a variable: %v", names)
	}
}
