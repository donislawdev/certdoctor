package carrier

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

const corpProxy = "http://corp.example:8080"

// routed is the row about the proxy of the one program on this machine, for this
// address.
func (w world) routed(t *testing.T, target string) proxy.Program {
	t.Helper()
	programs := Programs(w.ports(), w.dirs, Environment{Platform: w.platform, Variables: w.vars}, probe.Target{URL: target})
	if len(programs) != 1 {
		t.Fatalf("%d rows for one program: %+v", len(programs), programs)
	}
	return programs[0]
}

// routeCase is one machine and the proxy its program is told to use, as "setting
// in file = value", or the beginning of why that is not known after "? ".
type routeCase struct {
	name   string
	on     func(bench) world
	target string
	files  map[string]string
	vars   []string
	want   string
}

var routeCases = []routeCase{
	{name: "the Azure CLI has no such setting", on: debianAzure},
	{name: "and neither has the AWS CLI", on: linuxAWS, files: holding(awsSettings, "[default]\nproxy = "+corpProxy+"\n")},

	{name: "gcloud told nothing", on: linuxGcloud},
	{name: "gcloud's three properties", on: linuxGcloud, files: holding(gcloudSettings, proxyOfOwn),
		want: "proxy/address in " + gcloudSettings + " = http://proxy.test:3128"},
	{name: "a kind of its own", on: linuxGcloud,
		files: holding(gcloudSettings, "[proxy]\ntype = SOCKS5\naddress = proxy.test\nport = 1080\n"),
		want:  "proxy/address in " + gcloudSettings + " = socks5://proxy.test:1080"},
	{name: "gcloud's variables", on: linuxGcloud, vars: []string{"CLOUDSDK_PROXY_TYPE=http_no_tunnel",
		"CLOUDSDK_PROXY_ADDRESS=proxy.test", "CLOUDSDK_PROXY_PORT=80"}, want: "CLOUDSDK_PROXY_ADDRESS = http://proxy.test:80"},
	{name: "a kind nobody knows", on: linuxGcloud, files: holding(gcloudSettings, strings.Replace(proxyOfOwn, "http", "carrier", 1)),
		want: "? proxy/type in " + gcloudSettings + " is not a kind of proxy this program knows"},
	{name: "part of a proxy", on: linuxGcloud, files: holding(gcloudSettings, "[proxy]\ntype = http\n"), want: "? "},
	{name: "a file gcloud stops on", on: linuxGcloud, files: holding(gcloudSettings, "address = x\n"), want: "? "},
	{name: "a gcloud of another shape", on: linuxGcloud, files: map[string]string{gcloudList: "",
		"/usr/lib/google-cloud-sdk/lib/third_party/urllib3/_version.py":             "",
		"/usr/lib/google-cloud-sdk/platform/bundledpythonunix/lib/python3.14/os.py": ""},
		want: "? /usr/bin/gcloud is not in an installation of a shape this program reads"},

	{name: "conda told nothing", on: linuxConda, files: holding(condarc, saysRoot)},
	{name: "conda's proxy for this kind of address", on: linuxConda,
		files: holding(condarc, "proxy_servers:\n  http: http://other.example\n  https: "+corpProxy+"\n"),
		want:  "proxy_servers.https in " + condarc + " = " + corpProxy},
	{name: "the one for this server before it", on: linuxConda,
		files: holding(condarc, "proxy_servers:\n    https: http://other.example\n    'https://conda.corp.example': \""+corpProxy+"\"  # ours\n"),
		want:  "proxy_servers.https://conda.corp.example in " + condarc + " = " + corpProxy},
	{name: "the one for every address", on: linuxConda, files: holding(condarc, "proxy_servers:\n  all: "+corpProxy+"\n"),
		want: "proxy_servers.all in " + condarc + " = " + corpProxy},
	{name: "for http alone", on: linuxConda, files: holding(condarc, "proxy_servers:\n  http: "+corpProxy+"\n")},
	{name: "asked for over http", on: linuxConda, target: "http://conda.corp.example/",
		files: holding(condarc, "proxy_servers:\n  http: "+corpProxy+"\n"), want: "proxy_servers.http in " + condarc + " = " + corpProxy},
	{name: "a later file over an earlier one", on: linuxConda, files: map[string]string{
		ownRC: "proxy_servers:\n  https: http://other.example\n", condarc: "proxy_servers:\n  https: " + corpProxy + "\n"},
		want: "proxy_servers.https in " + condarc + " = " + corpProxy},
	{name: "and joined with it", on: linuxConda, files: map[string]string{
		ownRC: "proxy_servers:\n  https: " + corpProxy + "\n", condarc: "proxy_servers:\n  http: http://other.example\n"},
		want: "proxy_servers.https in " + ownRC + " = " + corpProxy},
	{name: "a value filled from a variable", on: linuxConda, files: holding(condarc, "proxy_servers:\n  https: http://$PLACE:8080\n"),
		vars: []string{"PLACE=corp.example"}, want: "proxy_servers.https in " + condarc + " = " + corpProxy},
	{name: "conda's variable", on: linuxConda, vars: []string{"CONDA_PROXY_SERVERS={'https': '" + corpProxy + "'}"},
		want: "? CONDA_PROXY_SERVERS is set"},
	{name: "a proxy switched off", on: linuxConda, files: holding(condarc, "proxy_servers:\n  https: false\n"), want: "? proxy_servers in "},
	{name: "a key marked final", on: linuxConda, files: holding(condarc, "proxy_servers:\n  https: "+corpProxy+" #!final\n"),
		want: "? proxy_servers in "},
	{name: "written on one line", on: linuxConda, files: holding(condarc, "proxy_servers: {https: \""+corpProxy+"\"}\n"),
		want: "? proxy_servers in "},
	{name: "written to another depth", on: linuxConda,
		files: holding(condarc, "proxy_servers:\n  https: "+corpProxy+"\n    http: http://other.example\n"), want: "? proxy_servers in "},
	{name: "a file conda stops on", on: linuxConda, files: holding(condarc, "- a list\n"), want: "? " + condarc},
	{name: "a CONDARC that is not whole", on: linuxConda, vars: []string{"CONDARC=my.yml"}, want: "? CONDARC is \"my.yml\""},
	{name: "a conda of another shape", on: linuxConda, files: map[string]string{condaList: "", "/opt/conda/ssl/cert.pem": "",
		"/opt/conda/lib/python3.14/site-packages/urllib3/_version.py": "", "/opt/conda/bin/conda": "#!/usr/bin/env python\n"},
		want: "? /opt/conda/bin/conda is not in an installation of a shape this program reads"},
}

// WHICH PROXY THESE PROGRAMS ARE TOLD TO USE BY THEIR OWN SETTINGS - ADR191. Every
// refused row has a twin that is read.
func TestTheProxyTheSettingsOfTheseProgramsName(t *testing.T) {
	for _, c := range routeCases {
		t.Run(c.name, func(t *testing.T) {
			w := c.on(bench{}).with(c.files).set(c.vars...)
			target := c.target
			if target == "" {
				target = "https://conda.corp.example/"
			}
			p := w.routed(t, target)
			got := ""
			switch {
			case p.Unread != "":
				got = "? " + filepath.ToSlash(p.Unread)
			case p.Own != nil && p.Own.File == "":
				got = p.Own.Setting + " = " + p.Own.Value
			case p.Own != nil:
				got = p.Own.Setting + " in " + filepath.ToSlash(p.Own.File) + " = " + p.Own.Value
			}
			if got != c.want && (!strings.HasPrefix(c.want, "? ") || !strings.HasPrefix(got, c.want)) {
				t.Errorf("told %q\n want %q", got, c.want)
			}
		})
	}
}

// THE FOUR ARE FOUND BY THE NAMES A TYPED COMMAND HAS, on Windows as well, and the
// AWS CLI reads the variables the way Python's own library does.
func TestTheFourProgramsAreFoundForTheProxyRows(t *testing.T) {
	for _, c := range []struct {
		on    func(bench) world
		name  string
		habit proxy.Habit
	}{
		{debianAzure, "azure-cli", proxy.HabitRequests}, {windowsAzure, "azure-cli", proxy.HabitRequests},
		{linuxGcloud, "gcloud", proxy.HabitRequests}, {windowsGcloud, "gcloud", proxy.HabitRequests},
		{linuxConda, "conda", proxy.HabitRequests}, {windowsConda, "conda", proxy.HabitRequests},
		{linuxAWS, "aws-cli", proxy.HabitPython}, {windowsAWS, "aws-cli", proxy.HabitPython},
	} {
		w := c.on(bench{})
		if p := w.routed(t, "https://a.example/"); p.Name != c.name || p.Habit != c.habit || filepath.Dir(p.Path) != w.dirs[0] || p.Unread != "" {
			t.Errorf("%s on %s: %+v", c.name, w.platform, p)
		}
	}
	empty := world{platform: "linux", dirs: []string{p("/usr/bin")}}
	if got := Programs(empty.ports(), empty.dirs, Environment{Platform: "linux"}, probe.Target{}); got != nil {
		t.Errorf("a machine without any of them has %+v", got)
	}
	// An address that cannot be taken apart matches no key.
	w := linuxConda(bench{}).with(holding(condarc, "proxy_servers:\n  https: "+corpProxy+"\n"))
	if p := w.routed(t, "https://[::1"); p.Own != nil {
		t.Errorf("an address nobody can read has the proxy %+v", p.Own)
	}
	// A file that opens and cannot be read to its end is not one that is missing.
	w.stuck = map[string]bool{p(condarc): true}
	if got := w.routed(t, "https://a.example/"); !strings.Contains(got.Unread, "could not be read by this program") {
		t.Errorf("a .condarc that cannot be read: %+v", got)
	}
}

// FuzzTheProxiesOfACondarcAreReadOrRefused reads the lines under proxy_servers.
//
// What it holds: a proxy a row names stands in the file, and a refusal never
// quotes it, because the lines hold passwords.
func FuzzTheProxiesOfACondarcAreReadOrRefused(f *testing.F) {
	for _, seed := range []string{
		"  https: " + corpProxy, "  'https://a.example': \"x\" # note", "  https: 'it''s'", "  https:", "    all: x\n  http: y", "  https: a: b", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, lines string) {
		w := world{disk: disk{files: map[string]string{p(condarc): "proxy_servers:\n" + lines + "\n"}}, platform: "linux"}
		m := machine{source: w.source, platform: "linux", lookup: probe.VariablesLookup(nil, "linux")}
		held := map[string]proxy.OwnProxy{}
		why := m.condaProxiesIn(p(condarc), held)
		if len(lines) > 60 && strings.Contains(why, lines) {
			t.Fatalf("the whole file came out in %q", why)
		}
		for key, own := range held {
			if !strings.Contains(lines, key) || !strings.ContainsAny(lines, `"'`) && !strings.Contains(lines, own.Value) {
				t.Fatalf("%q gave %q for %q", lines, own.Value, key)
			}
		}
	})
}
