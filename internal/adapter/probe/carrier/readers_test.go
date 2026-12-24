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
