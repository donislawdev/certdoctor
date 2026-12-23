package node

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The five releases probe S45 measured on 2026-12-21, side by side on one Linux
// machine - yarn 1.22.22 and 4.19.0, pnpm 10.34.10, 11.29.1 and 12.30.1 - each a
// link on PATH into its package, the way npm installs a global one.

// release is one of them: where its launcher is, the script it leads to, and what
// its package.json says.
type release struct{ launcher, script, name, version string }

var releases = []release{
	{p("/opt/y1/bin/yarn"), p("/opt/y1/lib/yarn/bin/yarn.js"), "yarn", "1.22.22"},
	{p("/opt/y4/bin/yarn"), p("/opt/y4/lib/cli-dist/bin/yarn.js"), "@yarnpkg/cli-dist", "4.19.0"},
	{p("/opt/p10/bin/pnpm"), p("/opt/p10/lib/pnpm/bin/pnpm.cjs"), "pnpm", "10.34.10"},
	{p("/opt/p11/bin/pnpm"), p("/opt/p11/lib/pnpm/bin/pnpm.mjs"), "pnpm", "11.29.1"},
	{p("/opt/p12/bin/pnpm"), p("/opt/p12/lib/pnpm/pnpm"), "pnpm", "12.30.1"},
}

// packageDir is the directory a release's package.json is in.
func (r release) packageDir() string {
	if strings.HasPrefix(r.version, "12.") {
		return filepath.Dir(r.script)
	}
	return filepath.Dir(filepath.Dir(r.script))
}

func packageJSON(name, version string) string {
	return `{"name":"` + name + `","version":"` + version + `"}`
}

// dirsOf is PATH on a machine with these releases, node's directory first.
func dirsOf(installed ...release) []string {
	dirs := []string{filepath.Dir(unixNode)}
	for _, r := range installed {
		dirs = append(dirs, filepath.Dir(r.launcher))
	}
	return dirs
}

// The platform's own store on it, in the spelling the probes ask for a file at a
// fixed place.
const (
	debianBundle  = "/etc/ssl/certs/ca-certificates.crt"
	debianRelease = "/etc/os-release"
)

// machineWith is that machine with these releases on it.
func machineWith(installed ...release) npmMachine {
	m := npmMachine{files: map[string]string{unixNode: "binary", debianBundle: "a bundle", debianRelease: "ID=debian\n"},
		links: map[string]string{}, errs: map[string]error{}, flaky: map[string]bool{}}
	for _, r := range installed {
		m.files[r.launcher], m.files[r.script] = "#!/usr/bin/env node\n", "#!/usr/bin/env node\n"
		m.files[filepath.Join(r.packageDir(), "package.json")] = packageJSON(r.name, r.version)
		m.links[r.launcher] = r.script
	}
	return m
}

// managersOf is what the rows of one machine are written from.
func managersOf(m npmMachine, env Environment, chain [][]byte, nodes ...string) managerRun {
	env.ExtraCACerts, _ = probe.VariablesLookup(env.Variables, env.Platform)("NODE_EXTRA_CA_CERTS")
	env.Target = probe.Target{URL: "https://registry.test:8443/"}
	ports := m.ports()
	run := managerRun{ports: ports, env: env, asked: askingAgain(ports, chain), reading: newConfigReading(ports, env),
		chain: chain, now: atNoon()}
	for _, instance := range nodes {
		run.nodes = append(run.nodes, aNodeRow(instance))
	}
	return run
}

// letter is one row's answer in one character, so a case is one line. A row that
// points at another and already has an answer of its own - pnpm 12 refusing an
// authority - is what it answers.
func letter(row report.TrustStore) byte {
	switch {
	case row.VerificationOff != nil:
		return 'V'
	case row.TrustsPresentedChain == nil && row.DefersTo == nil:
		return 'U'
	case row.TrustsPresentedChain == nil && row.DefersTo.Runtime == report.RuntimeNode:
		return 'N'
	case row.TrustsPresentedChain == nil:
		return 'P'
	case *row.TrustsPresentedChain:
		return 'T'
	}
	return 'R'
}

// The files the cases name, on that machine.
var (
	userNpmrc  = p("/home/jdoe/.npmrc")
	userYarnrc = p("/home/jdoe/.yarnrc")
	userYml    = p("/home/jdoe/.yarnrc.yml")
	homePEM    = p("/home/jdoe/corp.pem")
	pnpmRc     = p("/home/jdoe/.config/pnpm/rc")
	pnpmAuth   = p("/home/jdoe/.config/pnpm/auth.ini")
	pnpmYaml   = p("/home/jdoe/.config/pnpm/config.yaml")
	namedNpmrc = p("/etc/u.npmrc")
	otherNpmrc = p("/etc/a.npmrc")
)

// measuredCase is one machine's settings and the answer of each release, in the
// order of releases:
//
//	T  it trusts the chain, by a list it was given
//	R  it refuses the chain, by a list it was given
//	N  it takes the answer of its node
//	P  it takes the answer of the platform's store
//	V  it checks no certificate
//	U  the row cannot say, and says why
//
// /etc/ssl/corp.pem holds the root the chain ends at and /etc/ssl/other.pem
// another one, and {ROOT} and {OTHER} are the same two written as one quoted
// word.
type measuredCase struct {
	name  string
	files map[string]string
	vars  []string
	want  string
	// says stands in every row that is U.
	says string
}

const extraCorp = "NODE_EXTRA_CA_CERTS=/etc/ssl/corp.pem"

// EACH LINE IS A CASE OF PROBE S45, but for the ones under the last comment, and
// the answer is what that release did when it was asked to fetch a package -
// except a U, which is this program declining to say what it did not measure or
// does not judge.
var measuredCases = []measuredCase{
	{"nothing set", nil, nil, "NNNNP", ""},
	{"a file for node", nil, []string{extraCorp}, "NNNNT", ""},
	{"cafile in .npmrc", map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}, nil, "TNTTT", ""},
	{"cafile replaces node's file, and pnpm 12 keeps both",
		map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem"}, []string{extraCorp}, "RNRRT", ""},
	{"cafile that is not there", map[string]string{userNpmrc: "cafile=/missing.pem"}, []string{extraCorp}, "NNNNT", ""},
	{"cafile with no certificate in it",
		map[string]string{userNpmrc: "cafile=/etc/ssl/empty.pem", emptyPEM: "they are on the wiki\n"}, nil, "RNRRP", ""},
	{"ca in .npmrc", map[string]string{userNpmrc: "ca={ROOT}"}, nil, "TNTTT", ""},
	{"ca that is no whole certificate", map[string]string{userNpmrc: "ca=-----BEGIN CERTIFICATE-----"}, nil, "RNRRP", ""},
	{"an empty ca", map[string]string{userNpmrc: "ca="}, []string{extraCorp}, "NNNNT", ""},
	{"ca of null", map[string]string{userNpmrc: "ca=null"}, []string{extraCorp}, "NNNNT", ""},
	{"cafile wins over ca", map[string]string{userNpmrc: "ca={OTHER}\ncafile=/etc/ssl/corp.pem"}, nil, "TNTTT", ""},
	{"cafile wins over ca, and pnpm 12 counts both",
		map[string]string{userNpmrc: "ca={ROOT}\ncafile=/etc/ssl/other.pem"}, nil, "RNRRT", ""},
	{"the order of the two keys changes nothing",
		map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem\nca={ROOT}"}, nil, "RNRRT", ""},
	{"ca counts when cafile is not there",
		map[string]string{userNpmrc: "cafile=/missing.pem\nca={ROOT}"}, nil, "TNTTT", ""},
	{"cafile under ~, which pnpm 11 and 12 read as a directory of that name",
		map[string]string{userNpmrc: "cafile=~/corp.pem", homePEM: "{PEM}"}, nil, "TNTNP", ""},
	{"cafile from a variable", map[string]string{userNpmrc: "cafile=${CORP}"}, []string{"CORP=/etc/ssl/corp.pem"}, "TNTTT", ""},
	{"cafile without a directory, which pnpm 11 and 12 take from the file's own",
		map[string]string{userNpmrc: "cafile=corp.pem", homePEM: "{PEM}"}, nil, "UNUTT", "resolves against the directory"},
	{"strict-ssl=false in .npmrc, which yarn 1 ignores", map[string]string{userNpmrc: "strict-ssl=false"}, nil, "NNVVV", ""},
	{"strict-ssl of 0", map[string]string{userNpmrc: "strict-ssl=0"}, nil, "NNNNP", ""},
	{"an empty strict-ssl", map[string]string{userNpmrc: "strict-ssl="}, nil, "NNNNP", ""},
	{"strict-ssl=FALSE", map[string]string{userNpmrc: "strict-ssl=FALSE"}, nil, "NNNNP", ""},
	{"a list for this registry alone",
		map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem\n//registry.test:8443/:cafile=/etc/ssl/corp.pem"}, nil,
		"RNUUU", "gives this host certificates of its own"},
	{"several entries of ca", map[string]string{userNpmrc: "ca[]={OTHER}\nca[]={ROOT}"}, nil, "TNTTT", ""},
	{"ca twice, the last one counting but for pnpm 12",
		map[string]string{userNpmrc: "ca={ROOT}\nca={OTHER}"}, nil, "RNRRT", ""},
	{"cafile in a section, which pnpm 12 does not know",
		map[string]string{userNpmrc: "[corp]\ncafile=/etc/ssl/corp.pem"}, nil, "NNNNT", ""},
	{"a comment after the value, which pnpm 12 does not know",
		map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem ; ours"}, nil, "TNTTP", ""},
	{"cafile in double quotes", map[string]string{userNpmrc: `cafile="/etc/ssl/corp.pem"`}, nil, "TNTTT", ""},
	{"cafile in single quotes", map[string]string{userNpmrc: `cafile='/etc/ssl/corp.pem'`}, nil, "TNTTT", ""},
	{"a token's variable that is not set stops yarn 1 and takes the file from pnpm 10",
		map[string]string{userNpmrc: "//registry.example/:_authToken=${TOKEN}\ncafile=/etc/ssl/corp.pem"}, nil, "UNNTT",
		"names a variable that is not set"},
	{"a token with something to use instead, which yarn 1 does not know",
		map[string]string{userNpmrc: "//registry.example/:_authToken=${TOKEN:-x}\ncafile=/etc/ssl/corp.pem"}, nil, "UNTTT",
		"names a variable that is not set"},
	{"a token's variable that is empty",
		map[string]string{userNpmrc: "//registry.example/:_authToken=${TOKEN}\ncafile=/etc/ssl/corp.pem"},
		[]string{"TOKEN="}, "TNTTT", ""},

	{"npm_config_cafile", nil, []string{"npm_config_cafile=/etc/ssl/corp.pem"}, "TNTNP", ""},
	{"NPM_CONFIG_CAFILE", nil, []string{"NPM_CONFIG_CAFILE=/etc/ssl/corp.pem"}, "TNTNP", ""},
	{"npm_config_cafile over .npmrc", map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem"},
		[]string{"npm_config_cafile=/etc/ssl/corp.pem"}, "TNTRR", ""},
	{"an empty npm_config_cafile hides .npmrc from yarn 1 alone",
		map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}, []string{"npm_config_cafile="}, "NNTTT", ""},
	{"npm_config_ca", nil, []string{"npm_config_ca=x"}, "UNUNP", "itself, and this program judges a list"},
	{"npm_config_strict_ssl=false", nil, []string{"npm_config_strict_ssl=false"}, "NNVNP", ""},
	{"an empty npm_config_strict_ssl", nil, []string{"npm_config_strict_ssl="}, "NNNNP", ""},
	{"npm_config_userconfig", map[string]string{namedNpmrc: "cafile=/etc/ssl/corp.pem"},
		[]string{"npm_config_userconfig=/etc/u.npmrc"}, "TNTTT", ""},
	{"npm_config_globalconfig", map[string]string{namedNpmrc: "cafile=/etc/ssl/corp.pem"},
		[]string{"npm_config_globalconfig=/etc/u.npmrc"}, "NNTNP", ""},
	{"the global npmrc under PREFIX", map[string]string{p("/opt/prefix/etc/npmrc"): "cafile=/etc/ssl/corp.pem"},
		[]string{"PREFIX=/opt/prefix"}, "TNTNP", ""},

	{"cafile in .yarnrc", map[string]string{userYarnrc: `cafile "/etc/ssl/corp.pem"`}, nil, "TNNNP", ""},
	{".yarnrc over .npmrc",
		map[string]string{userYarnrc: `cafile "/etc/ssl/other.pem"`, userNpmrc: "cafile=/etc/ssl/corp.pem"}, nil, "RNTTT", ""},
	{".yarnrc over npm_config_cafile", map[string]string{userYarnrc: `cafile "/etc/ssl/other.pem"`},
		[]string{"npm_config_cafile=/etc/ssl/corp.pem"}, "RNTNP", ""},
	{"strict-ssl false in .yarnrc", map[string]string{userYarnrc: "strict-ssl false"}, nil, "VNNNP", ""},
	{"strict-ssl 0 in .yarnrc", map[string]string{userYarnrc: "strict-ssl 0"}, nil, "VNNNP", ""},
	{`strict-ssl "false" in .yarnrc, which is a word`, map[string]string{userYarnrc: `strict-ssl "false"`}, nil, "NNNNP", ""},
	{"cafile without quotes", map[string]string{userYarnrc: "cafile /etc/ssl/corp.pem"}, nil, "TNNNP", ""},
	{"cafile and a colon", map[string]string{userYarnrc: `cafile: "/etc/ssl/corp.pem"`}, nil, "TNNNP", ""},
	{"the key in quotes, a comment after the value",
		map[string]string{userYarnrc: "# ours\n\"cafile\" \"/etc/ssl/corp.pem\" # corp"}, nil, "TNNNP", ""},
	{"cafile twice", map[string]string{userYarnrc: "cafile \"/etc/ssl/other.pem\"\r\ncafile \"/etc/ssl/corp.pem\""}, nil,
		"TNNNP", ""},
	{"ca in .yarnrc", map[string]string{userYarnrc: "ca {ROOT}"}, nil, "TNNNP", ""},
	{"cafile over ca in .yarnrc", map[string]string{userYarnrc: "cafile \"/etc/ssl/other.pem\"\nca {ROOT}"}, nil, "RNNNP", ""},
	{"an argument in .yarnrc, which is no setting", map[string]string{userYarnrc: `--cafile "/etc/ssl/corp.pem"`}, nil,
		"NNNNP", ""},
	{"the global yarnrc under PREFIX", map[string]string{p("/opt/prefix/etc/yarnrc"): `cafile "/etc/ssl/corp.pem"`},
		[]string{"PREFIX=/opt/prefix"}, "TNNNP", ""},
	{"yarn_cafile, on which yarn 4 stops", nil, []string{"yarn_cafile=/etc/ssl/corp.pem"}, "TUNNP", "does not know"},
	{"YARN_CAFILE over .yarnrc", map[string]string{userYarnrc: `cafile "/etc/ssl/other.pem"`},
		[]string{"YARN_CAFILE=/etc/ssl/corp.pem"}, "TUNNP", "does not know"},
	{"an empty yarn_cafile over .yarnrc", map[string]string{userYarnrc: `cafile "/etc/ssl/corp.pem"`},
		[]string{"yarn_cafile="}, "NUNNP", "does not know"},
	{"YARN_STRICT_SSL=false", nil, []string{"YARN_STRICT_SSL=false"}, "VUNNP", "does not know"},
	{"YARN_STRICT_SSL=0", nil, []string{"YARN_STRICT_SSL=0"}, "NUNNP", "does not know"},
	{"an empty YARN_STRICT_SSL", nil, []string{"YARN_STRICT_SSL="}, "VUNNP", "does not know"},
	{"yarn-path in .yarnrc", map[string]string{userYarnrc: `yarn-path "/opt/other.js"`}, nil, "UNNNP", "makes it start the yarn at"},
	{"yarnPath in .yarnrc.yml", map[string]string{userYml: `yarnPath: "/opt/other.js"`}, nil, "UUNNP",
		"makes it start the yarn at"},
	{"YARN_IGNORE_PATH takes both away",
		map[string]string{userYarnrc: `yarn-path "/opt/other.js"`, userYml: `yarnPath: "/opt/other.js"`},
		[]string{"YARN_IGNORE_PATH=1"}, "NNNNP", ""},

	{"httpsCaFilePath", map[string]string{userYml: `httpsCaFilePath: "/etc/ssl/corp.pem"`}, nil, "NTNNP", ""},
	{"httpsCaFilePath without quotes", map[string]string{userYml: "httpsCaFilePath: /etc/ssl/corp.pem"}, nil, "NTNNP", ""},
	{"httpsCaFilePath replaces node's file", map[string]string{userYml: "httpsCaFilePath: /etc/ssl/other.pem"},
		[]string{extraCorp}, "NRNNT", ""},
	{"httpsCaFilePath that is not there, on which yarn 4 stops",
		map[string]string{userYml: "httpsCaFilePath: /missing.pem"}, nil, "NUNNP", "is not there"},
	{"httpsCaFilePath with no certificate in it",
		map[string]string{userYml: "httpsCaFilePath: /etc/ssl/empty.pem", emptyPEM: "they are on the wiki\n"}, nil, "NRNNP", ""},
	{"httpsCaFilePath beside the file", map[string]string{userYml: "httpsCaFilePath: corp.pem", homePEM: "{PEM}"}, nil,
		"NTNNP", ""},
	{"httpsCaFilePath under ~, which is a directory of that name",
		map[string]string{userYml: "httpsCaFilePath: ~/corp.pem", homePEM: "{PEM}"}, nil, "NUNNP", "is not there"},
	{"httpsCaFilePath from a variable", map[string]string{userYml: `httpsCaFilePath: "${CORP}"`},
		[]string{"CORP=/etc/ssl/corp.pem"}, "NTNNP", ""},
	{"httpsCaFilePath of null", map[string]string{userYml: "httpsCaFilePath: null"}, nil, "NUNNP", "is not there"},
	{"enableStrictSsl: false", map[string]string{userYml: "enableStrictSsl: false"}, nil, "NVNNP", ""},
	{`enableStrictSsl: "false"`, map[string]string{userYml: `enableStrictSsl: "false"`}, nil, "NVNNP", ""},
	{"a list for some hosts",
		map[string]string{userYml: "networkSettings:\n  \"registry.test\":\n    httpsCaFilePath: /etc/ssl/corp.pem"}, nil,
		"NUNNP", "does not match"},
	{"YARN_HTTPS_CA_FILE_PATH over the file", map[string]string{userYml: "httpsCaFilePath: /etc/ssl/other.pem"},
		[]string{"YARN_HTTPS_CA_FILE_PATH=/etc/ssl/corp.pem"}, "NTNNP", ""},
	{"an empty YARN_HTTPS_CA_FILE_PATH", map[string]string{userYml: "httpsCaFilePath: /etc/ssl/corp.pem"},
		[]string{"YARN_HTTPS_CA_FILE_PATH="}, "NUNNP", "names no file"},
	{"YARN_ENABLE_STRICT_SSL=false", nil, []string{"YARN_ENABLE_STRICT_SSL=false"}, "NVNNP", ""},
	{"YARN_ENABLE_STRICT_SSL=0", nil, []string{"YARN_ENABLE_STRICT_SSL=0"}, "NVNNP", ""},
	{"caFilePath, the older name", map[string]string{userYml: "caFilePath: /etc/ssl/corp.pem"}, nil, "NNNNP", ""},

	{"cafile in pnpm's rc, which counts for nothing", map[string]string{pnpmRc: "cafile=/etc/ssl/corp.pem"}, nil, "NNNNP", ""},
	{"ca in pnpm's rc", map[string]string{pnpmRc: "ca={ROOT}"}, nil, "NNTNP", ""},
	{"strict-ssl=false in pnpm's rc", map[string]string{pnpmRc: "strict-ssl=false"}, nil, "NNVNP", ""},
	{"cafile in auth.ini", map[string]string{pnpmAuth: "cafile=/etc/ssl/corp.pem"}, nil, "NNNTT", ""},
	{"auth.ini over .npmrc",
		map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem", pnpmAuth: "cafile=/etc/ssl/corp.pem"}, nil, "RNRTT", ""},
	{"strict-ssl=false in auth.ini", map[string]string{pnpmAuth: "strict-ssl=false"}, nil, "NNNVV", ""},
	{"cafile in auth.ini over ca in .npmrc",
		map[string]string{userNpmrc: "ca={ROOT}", pnpmAuth: "cafile=/etc/ssl/other.pem"}, nil, "TNTRT", ""},
	{"ca in auth.ini over cafile in .npmrc",
		map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem", pnpmAuth: "ca={OTHER}"}, nil, "TNTRT", ""},
	{"cafile of auth.ini that is not there takes the one in .npmrc away",
		map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem", pnpmAuth: "cafile=/missing.pem"}, nil, "TNTNP", ""},
	{"an empty cafile in auth.ini does too",
		map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem", pnpmAuth: "cafile="}, nil, "TNTNP", ""},
	{"strictSsl: false", map[string]string{pnpmYaml: "strictSsl: false"}, nil, "NNNVV", ""},
	{"strictSsl: true over .npmrc", map[string]string{pnpmYaml: "strictSsl: true", userNpmrc: "strict-ssl=false"}, nil,
		"NNVNP", ""},
	{"strict-ssl in config.yaml, which is no setting", map[string]string{pnpmYaml: "strict-ssl: false"}, nil, "NNNNP", ""},
	{"cafile in config.yaml", map[string]string{pnpmYaml: "cafile: /etc/ssl/corp.pem"}, nil, "NNNTP", ""},
	{".npmrc over cafile in config.yaml",
		map[string]string{pnpmYaml: "cafile: /etc/ssl/other.pem", userNpmrc: "cafile=/etc/ssl/corp.pem"}, nil, "TNTTT", ""},
	{"ca in config.yaml", map[string]string{pnpmYaml: "ca: {ROOT}"}, nil, "NNNUP", "written where this program does not read one"},
	{"npmrcAuthFile", map[string]string{pnpmYaml: "npmrcAuthFile: /etc/u.npmrc", namedNpmrc: "cafile=/etc/ssl/corp.pem"}, nil,
		"NNNTT", ""},
	{"npmrcAuthFile under ~, which pnpm 12 does not read",
		map[string]string{pnpmYaml: `npmrcAuthFile: "~/u.npmrc"`, p("/home/jdoe/u.npmrc"): "cafile=/etc/ssl/corp.pem"}, nil,
		"NNNTU", "resolves against the directory"},
	{"npmrcAuthFile over npm's variable",
		map[string]string{pnpmYaml: "npmrcAuthFile: /etc/a.npmrc", otherNpmrc: "cafile=/etc/ssl/other.pem",
			namedNpmrc: "cafile=/etc/ssl/corp.pem"}, []string{"npm_config_userconfig=/etc/u.npmrc"}, "TNTRR", ""},
	{"pnpm_config_npmrc_auth_file", map[string]string{namedNpmrc: "cafile=/etc/ssl/corp.pem"},
		[]string{"pnpm_config_npmrc_auth_file=/etc/u.npmrc"}, "NNNTT", ""},
	{"PNPM_CONFIG_USERCONFIG", map[string]string{namedNpmrc: "cafile=/etc/ssl/corp.pem"},
		[]string{"PNPM_CONFIG_USERCONFIG=/etc/u.npmrc"}, "NNNTT", ""},
	{"pnpm_config_strict_ssl=false", nil, []string{"pnpm_config_strict_ssl=false"}, "NNNVV", ""},
	{"pnpm_config_strict_ssl=0", nil, []string{"pnpm_config_strict_ssl=0"}, "NNNNP", ""},
	{"pnpm_config_cafile", nil, []string{"pnpm_config_cafile=/etc/ssl/corp.pem"}, "NNNTP", ""},
	{".npmrc over pnpm_config_cafile", map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem"},
		[]string{"PNPM_CONFIG_CAFILE=/etc/ssl/corp.pem"}, "RNRRR", ""},
	{"pnpm_config_cafile over config.yaml", map[string]string{pnpmYaml: "cafile: /etc/ssl/other.pem"},
		[]string{"pnpm_config_cafile=/etc/ssl/corp.pem"}, "NNNTP", ""},
	{"pnpm_config_cafile that is not there", nil, []string{"pnpm_config_cafile=/missing.pem", extraCorp}, "NNNNT", ""},
	{"pnpm_config_cafile with no certificate in it", map[string]string{emptyPEM: "they are on the wiki\n"},
		[]string{"pnpm_config_cafile=/etc/ssl/empty.pem"}, "NNNRP", ""},
	{"pnpm_config_ca", nil, []string{"pnpm_config_ca=x"}, "NNNUP", "itself, and this program judges a list"},
	{"XDG_CONFIG_HOME moves rc", map[string]string{p("/etc/xdg/pnpm/rc"): "strict-ssl=false"},
		[]string{"XDG_CONFIG_HOME=/etc/xdg"}, "NNVNP", ""},
	{"XDG_CONFIG_HOME moves config.yaml", map[string]string{p("/etc/xdg/pnpm/config.yaml"): "strictSsl: false"},
		[]string{"XDG_CONFIG_HOME=/etc/xdg"}, "NNNVV", ""},

	{"SSL_CERT_FILE", nil, []string{"SSL_CERT_FILE=/etc/ssl/corp.pem"}, "NNNNT", ""},
	{"SSL_CERT_FILE naming another root", nil, []string{"SSL_CERT_FILE=/etc/ssl/other.pem"}, "NNNNR", ""},
	{"SSL_CERT_FILE that is not there", nil, []string{"SSL_CERT_FILE=/missing.pem"}, "NNNNU", "holds no certificate this program can read"},
	{"a file for node that does not close the chain", nil, []string{"NODE_EXTRA_CA_CERTS=/etc/ssl/other.pem"}, "NNNNP", ""},

	// READ IN THE SOURCES AND NOT MEASURED, the same rules met from another side.
	{"ca of false", map[string]string{userNpmrc: "ca=false"}, nil, "NNNNP", ""},
	{"a list for another registry alone", map[string]string{userNpmrc: "//other.test/:ca=x"}, nil, "NNNNP", ""},
	{"YARN_STRICT_SSL=true", map[string]string{userYarnrc: "strict-ssl false"}, []string{"YARN_STRICT_SSL=true"}, "NUNNP",
		"does not know"},
	{"an empty ca in auth.ini", map[string]string{userNpmrc: "ca={ROOT}", pnpmAuth: "ca="}, nil, "TNTNP", ""},
	{"pnpm_config_strict_ssl=true over .npmrc", map[string]string{userNpmrc: "strict-ssl=false"},
		[]string{"PNPM_CONFIG_STRICT_SSL=true"}, "NNVNP", ""},
	{"a second strict-ssl that is no word, which takes the first away",
		map[string]string{userNpmrc: "strict-ssl=false\nstrict-ssl=maybe"}, nil, "NNNNP", ""},
	{"cafile over SSL_CERT_FILE", map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem"},
		[]string{"SSL_CERT_FILE=/etc/ssl/corp.pem"}, "RNRRR", ""},
	{"a value in broken quotes, for which pnpm 10 drops the file",
		map[string]string{userNpmrc: "note=\"a\\qb\"\ncafile=/etc/ssl/corp.pem"}, nil, "TNNTT", ""},
	{"a variable written in a form nobody fills",
		map[string]string{userNpmrc: "note=${X?}\ncafile=/etc/ssl/corp.pem"}, nil, "UNUTT", "in a form this program does not follow"},
	{"the key in quotes", map[string]string{userNpmrc: `"cafile"=/etc/ssl/corp.pem`}, nil, "TNTTT", ""},
	{"a word in auth.ini that is neither, which hides the user's from pnpm 11 alone",
		map[string]string{pnpmAuth: "strict-ssl=maybe", userNpmrc: "strict-ssl=false"}, nil, "NNVNV", ""},
	{"cafile of false in .npmrc", map[string]string{userNpmrc: "cafile=false\nca={ROOT}"}, nil, "UNTTT", "is not a path"},
	{"PNPM_CONFIG_HOME, which moves pnpm 12 alone", map[string]string{p("/etc/ph/auth.ini"): "cafile=/etc/ssl/corp.pem"},
		[]string{"PNPM_CONFIG_HOME=/etc/ph"}, "NNNNT", ""},
	{"a file for node with no certificate in it", map[string]string{emptyPEM: "they are on the wiki\n"},
		[]string{"NODE_EXTRA_CA_CERTS=/etc/ssl/empty.pem"}, "NNNNP", ""},
}

// aMeasuredMachine is the five releases with one case's settings.
func aMeasuredMachine(t *testing.T, b bench, files map[string]string) npmMachine {
	t.Helper()
	m := machineWith(releases...)
	m.files[corpPEM], m.files[otherPEM] = pemOf(b.root), pemOf(b.other)
	fill := strings.NewReplacer("{ROOT}", jsonOf(t, pemOf(b.root)), "{OTHER}", jsonOf(t, pemOf(b.other)), "{PEM}", pemOf(b.root))
	for path, text := range files {
		m.files[path] = fill.Replace(text)
	}
	return m
}

// answersOf is the letter of every row of that machine, and the sentences of
// the rows that cannot say.
func answersOf(t *testing.T, m npmMachine, vars []string, chain [][]byte) (string, []string) {
	t.Helper()
	rows := managersOf(m, unixEnv(vars...), chain, unixNode).rows(dirsOf(releases...))
	var letters strings.Builder
	var unknown []string
	for i := range rows {
		if broken := breachOf(rows[i]); broken != "" {
			t.Fatalf("the row of %s breaks the contract: %s", rows[i].Instance, broken)
		}
		letters.WriteByte(letter(rows[i]))
		if letter(rows[i]) == 'U' {
			unknown = append(unknown, rows[i].NotAssessed)
		}
	}
	return letters.String(), unknown
}

func breachOf(row report.TrustStore) string {
	return report.Finding{Kind: report.FindingTrustStore, Summary: "one row", Source: report.SourceDetected,
		TrustStore: &row}.Breach()
}

// WHAT EACH RELEASE TRUSTS IS WHAT PROBE S45 MEASURED IT TRUSTING. The canary is
// in the table: no two of the five answer every line alike, so a reader handed
// the wrong release fails here.
func TestEachReleaseReadsItsSettingsAsMeasured(t *testing.T) {
	b := newBench(t)
	for _, c := range measuredCases {
		t.Run(c.name, func(t *testing.T) {
			got, unknown := answersOf(t, aMeasuredMachine(t, b, c.files), c.vars, [][]byte{b.leaf, b.inter})
			if got != c.want {
				t.Fatalf("the five releases answered %s, want %s (%q)", got, c.want, unknown)
			}
			for _, said := range unknown {
				if !strings.Contains(said, c.says) {
					t.Errorf("a row says %q, want %q in it", said, c.says)
				}
			}
		})
	}
}

// AN INTERMEDIATE ALONE IN A LIST ENDS A CHAIN FOR pnpm 12 ON LINUX and for
// nobody else - S45. The others are refused by it, and this program says of a
// list with no root in it that it holds none.
func TestAnIntermediateAloneEndsAChainForPnpm12Alone(t *testing.T) {
	b := newBench(t)
	chain := [][]byte{b.leaf, b.inter}
	m := aMeasuredMachine(t, b, map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem", corpPEM: pemOf(b.inter)})
	if got, _ := answersOf(t, m, nil, chain); got != "UNUUT" {
		t.Errorf("an intermediate alone in cafile gave %s, want UNUUT", got)
	}
	m = aMeasuredMachine(t, b, map[string]string{corpPEM: pemOf(b.inter)})
	if got, _ := answersOf(t, m, []string{extraCorp}, chain); got != "NNNNT" {
		t.Errorf("an intermediate alone in NODE_EXTRA_CA_CERTS gave %s, want NNNNT", got)
	}
}

// A CAFILE THAT IS A DIRECTORY STOPS pnpm 10 and is nothing to the others - S45.
func TestACafileThatIsADirectoryStopsPnpm10Alone(t *testing.T) {
	b := newBench(t)
	m := aMeasuredMachine(t, b, map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"})
	m.errs[corpPEM] = &file.NotRegular{Path: corpPEM, Mode: fs.ModeDir}
	got, unknown := answersOf(t, m, nil, [][]byte{b.leaf, b.inter})
	if got != "NNUNP" || !strings.Contains(unknown[0], "could not be read by this program") {
		t.Errorf("a directory gave %s saying %q", got, unknown)
	}
}

// A ROW SAYS WHICH SETTING CHOSE ITS LIST AND WHERE A PERSON CHANGES IT.
func TestARowNamesTheSettingItsListCameFrom(t *testing.T) {
	b := newBench(t)
	cases := []struct {
		files    map[string]string
		vars     []string
		at       int
		selected string
		place    string
		counted  int
	}{
		{map[string]string{userYarnrc: `cafile "/etc/ssl/corp.pem"`}, nil, 0, "PATH cafile", corpPEM, 1},
		{map[string]string{userYarnrc: "ca {ROOT}"}, nil, 0, "PATH ca", userYarnrc, 1},
		{map[string]string{userYml: "httpsCaFilePath: /etc/ssl/corp.pem"}, nil, 1, "PATH httpsCaFilePath", corpPEM, 1},
		{nil, []string{"YARN_HTTPS_CA_FILE_PATH=/etc/ssl/corp.pem"}, 1, "PATH YARN_HTTPS_CA_FILE_PATH", corpPEM, 1},
		{nil, []string{"npm_config_cafile=/etc/ssl/corp.pem"}, 2, "PATH npm_config_cafile", corpPEM, 1},
		{map[string]string{pnpmYaml: "cafile: /etc/ssl/corp.pem"}, nil, 3, "PATH cafile", corpPEM, 1},
		{map[string]string{userNpmrc: "ca={ROOT}"}, nil, 4, "PATH ca", userNpmrc, 1},
		{map[string]string{userNpmrc: "ca={ROOT}\ncafile=/etc/ssl/other.pem"}, nil, 4, "PATH cafile ca", otherPEM, 2},
		{map[string]string{userNpmrc: "cafile=/etc/ssl/other.pem"}, []string{extraCorp}, 4, "PATH cafile NODE_EXTRA_CA_CERTS",
			otherPEM, 2},
		{nil, []string{extraCorp}, 4, "PATH NODE_EXTRA_CA_CERTS", corpPEM, 1},
		{nil, []string{"SSL_CERT_FILE=/etc/ssl/corp.pem"}, 4, "PATH SSL_CERT_FILE", corpPEM, 1},
	}
	for _, c := range cases {
		m := aMeasuredMachine(t, b, c.files)
		row := managersOf(m, unixEnv(c.vars...), [][]byte{b.leaf, b.inter}, unixNode).rows(dirsOf(releases...))[c.at]
		if got := strings.Join(row.SelectedBy, " "); got != c.selected || row.StorePath != c.place ||
			row.StoreForm != report.StoreFile || row.TrustAnchorCount != c.counted {
			t.Errorf("%v %v: chosen by %q at %s with %d anchors, want %q at %s with %d", c.files, c.vars, got,
				row.StorePath, row.TrustAnchorCount, c.selected, c.place, c.counted)
		}
	}
}

// A CHECK THAT IS OFF NAMES THE SETTING, THE FILE AND WHAT IT HOLDS - ADR169.
func TestACheckThatIsOffNamesItsSetting(t *testing.T) {
	b := newBench(t)
	cases := []struct {
		files map[string]string
		vars  []string
		at    int
		off   report.VerificationOff
		says  string
	}{
		{map[string]string{userYarnrc: "strict-ssl 0"}, nil, 0, report.VerificationOff{Setting: "strict-ssl", File: userYarnrc},
			"strict-ssl is 0 in " + userYarnrc + ", so yarn accepts"},
		{nil, []string{"YARN_STRICT_SSL="}, 0, report.VerificationOff{Setting: "YARN_STRICT_SSL"},
			"YARN_STRICT_SSL is empty, so yarn accepts"},
		{map[string]string{userYml: "enableStrictSsl: 0"}, nil, 1, report.VerificationOff{Setting: "enableStrictSsl", File: userYml},
			"enableStrictSsl is 0 in " + userYml + ", so yarn accepts"},
		{map[string]string{pnpmYaml: "strictSsl: false"}, nil, 4, report.VerificationOff{Setting: "strictSsl", File: pnpmYaml},
			"strictSsl is false in " + pnpmYaml + ", so pnpm accepts"},
	}
	for _, c := range cases {
		m := aMeasuredMachine(t, b, c.files)
		row := managersOf(m, unixEnv(c.vars...), nil, unixNode).rows(dirsOf(releases...))[c.at]
		if !sameOff(row.VerificationOff, &c.off) || !strings.Contains(row.NotAssessed, c.says) {
			t.Errorf("got %+v saying %q, want %+v saying %q", row.VerificationOff, row.NotAssessed, c.off, c.says)
		}
	}
}
