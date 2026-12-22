package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// windowsCorp is a list on that platform.
var windowsCorp = p("C:/certs/corp.pem")

// pnpm12On is a pnpm 12 alone on a machine of this platform, with the files
// given beside it.
func pnpm12On(platform string, files map[string]string) (npmMachine, Environment, []string) {
	if platform == "windows" {
		m := npmMachine{files: map[string]string{filepath.Join(roaming, "pnpm.cmd"): cmdNative(`node_modules\pnpm\pnpm`),
			filepath.Join(roaming, "node_modules", "pnpm", "package.json"): packageJSON("pnpm", "12.30.1")}}
		return withFiles(m, files), windowsEnv(), []string{roaming}
	}
	env := unixEnv()
	env.Platform = platform
	return withFiles(machineWith(releases[pnpm12]), files), env, dirsOf(releases[pnpm12])
}

// pnpm 12 WITH NO LIST TAKES THE PLATFORM'S STORE - the current user's on
// Windows, the distribution's file on Linux - and where this program cannot read
// that store the row says so.
func TestPnpm12PointsAtThePlatformsStore(t *testing.T) {
	const redHats = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
	cases := []struct {
		name, platform string
		files          map[string]string
		instance, says string
	}{
		{"Linux", "linux", nil, "debian", ""},
		{"Windows", "windows", nil, report.InstanceCurrentUser, ""},
		{"macOS", "darwin", nil, "", "does not read on this platform yet"},
		{"no bundle", "linux", map[string]string{debianBundle: absent}, "", "no CA bundle is at any of the places"},
		{"another file first", "linux", map[string]string{debianBundle: absent, redHats: "a bundle",
			"/etc/pki/tls/certs/ca-bundle.crt": "another"}, "", "which is not the same file"},
	}
	for _, c := range cases {
		m, env, dirs := pnpm12On(c.platform, c.files)
		rows := managersOf(m, env, nil).rows(dirs)
		if len(rows) != 1 || rows[0].StoreForm != report.StoreSystem || breachOf(rows[0]) != "" {
			t.Fatalf("%s gave %+v (%s)", c.name, rows, breachOf(rows[0]))
		}
		row := rows[0]
		if c.instance == "" {
			if row.DefersTo != nil || !strings.Contains(row.NotAssessed, c.says) {
				t.Errorf("%s points at %+v saying %q, want %q", c.name, row.DefersTo, row.NotAssessed, c.says)
			}
			continue
		}
		if row.DefersTo == nil || *row.DefersTo != (report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: c.instance}) {
			t.Errorf("%s points at %+v, want the platform store of %s", c.name, row.DefersTo, c.instance)
		}
	}
}

// NODE_EXTRA_CA_CERTS IS ADDED TO THE PLATFORM'S STORE, and answers alone when it
// closes the chain. Windows takes a root alone from it and Linux any certificate
// - S45 - and nobody measured macOS, where it answers nothing.
func TestPnpm12AddsNodesFileByThePlatformsRules(t *testing.T) {
	b := newBench(t)
	for platform, want := range map[string]string{"linux": "TT", "windows": "TP", "darwin": "UU"} {
		got := ""
		for _, extra := range [][]byte{b.root, b.inter} {
			m, env, dirs := pnpm12On(platform, map[string]string{corpPEM: pemOf(extra)})
			env.Variables = append(env.Variables, extraCorp)
			if platform == "windows" {
				m = withFiles(m, map[string]string{windowsCorp: pemOf(extra)})
				env.Variables[len(env.Variables)-1] = "NODE_EXTRA_CA_CERTS=C:/certs/corp.pem"
			}
			got += string(letter(managersOf(m, env, [][]byte{b.leaf, b.inter}).rows(dirs)[0]))
		}
		if got != want {
			t.Errorf("a root and an intermediate for node on %s gave %s, want %s", platform, got, want)
		}
	}
}

// A SERVER WHOSE OWN CERTIFICATE SAYS IT IS AN AUTHORITY IS REFUSED BY pnpm 12
// ALONE, whatever list holds it - S45: a self-signed certificate with CA:TRUE,
// and the same one with CA:FALSE beside it, which everybody trusted.
func TestPnpm12RefusesAServerThatIsAnAuthority(t *testing.T) {
	b := newBench(t)
	authority, _ := mint(t, "registry.test", 9, nil, nil, true)
	server, _ := mint(t, "registry.test", 10, nil, nil, false)
	named := map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}
	for _, c := range []struct {
		name  string
		leaf  []byte
		files map[string]string
		vars  []string
		want  string
	}{
		{"CA:TRUE in cafile", authority, named, nil, "TNTTR"},
		{"CA:FALSE in cafile", server, named, nil, "TNTTT"},
		{"CA:TRUE for node", authority, nil, []string{extraCorp}, "NNNNR"},
		{"CA:FALSE for node", server, nil, []string{extraCorp}, "NNNNT"},
		{"CA:TRUE in no list", authority, nil, nil, "NNNNR"},
	} {
		m := aMeasuredMachine(t, b, c.files)
		m.files[corpPEM] = pemOf(c.leaf)
		if got, _ := answersOf(t, m, c.vars, [][]byte{c.leaf}); got != c.want {
			t.Errorf("%s gave %s, want %s", c.name, got, c.want)
		}
		row := managersOf(m, unixEnv(c.vars...), [][]byte{c.leaf}, unixNode).rows(dirsOf(releases...))[pnpm12]
		if letter(row) == 'R' && (row.TrustFailure != report.NonconformingCertificate ||
			!strings.Contains(row.RefusalDetail, "says it is a certificate authority")) {
			t.Errorf("%s is refused as %s (%s)", c.name, row.TrustFailure, row.RefusalDetail)
		}
	}
	// ON WINDOWS the verifier is the platform's, which has no such rule.
	m, env, dirs := pnpm12On("windows", map[string]string{windowsCorp: pemOf(authority)})
	env.Variables = append(env.Variables, "NODE_EXTRA_CA_CERTS=C:/certs/corp.pem")
	if row := managersOf(m, env, [][]byte{authority}).rows(dirs)[0]; letter(row) != 'T' {
		t.Errorf("on Windows it gave %+v, want trusted", row)
	}
}

// A PATH WINDOWS READS FROM THE DRIVE IT IS ON has no one answer, and the row
// says that. The canary is the whole path beside it, which is followed.
func TestPnpm12OnWindowsFollowsOnlyAWholePath(t *testing.T) {
	b := newBench(t)
	for cafile, want := range map[string]byte{"C:/certs/corp.pem": 'T', "/certs/corp.pem": 'U'} {
		m, env, dirs := pnpm12On("windows", map[string]string{windowsCorp: pemOf(b.root),
			p("C:/Users/jdoe/.npmrc"): "cafile=" + cafile})
		row := managersOf(m, env, [][]byte{b.leaf, b.inter}).rows(dirs)[0]
		if letter(row) != want || want == 'U' && !strings.Contains(row.NotAssessed, "a Windows path this program does not follow") {
			t.Errorf("cafile=%s gave %c saying %q, want %c", cafile, letter(row), row.NotAssessed, want)
		}
	}
}

// ONE LINE OF A FILE AS pnpm 12 READS IT - npmrc_auth/ini.rs.
func TestNativeLineReadsAsPnpm12Does(t *testing.T) {
	for line, want := range map[string][2]string{
		"cafile = /etc/ssl/corp.pem ": {"cafile", "/etc/ssl/corp.pem"},
		`"a=b" = 'c'`:                 {"a=b", "c"},
		`"a\"b"=c`:                    {`a"b`, "c"},
		"a='":                         {"a", ""},
		`a="b\nc"`:                    {"a", "b\nc"},
		`a="b\qc"`:                    {"a", `"b\qc"`},
		"a=b ; c":                     {"a", "b ; c"},
	} {
		key, value, ok := nativeLine(line)
		if !ok || key != want[0] || value != want[1] {
			t.Errorf("%q read as %q and %q (%v), want %q", line, key, value, ok, want)
		}
	}
	for _, line := range []string{"", "  ", "; a=b", "# a=b", "alone", `"alone"`} {
		if key, value, ok := nativeLine(line); ok {
			t.Errorf("%q read as %q and %q, want nothing", line, key, value)
		}
	}
}
