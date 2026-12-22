package node

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// unsure is one of the five releases with a setting this program does not
// answer for, and the words its row says instead.
type unsure struct {
	name  string
	at    int
	files map[string]string
	// err is a file that opens into something other than text - on another host,
	// or too large - which is not the same as one that is not there.
	err      string
	vars     []string
	homeless bool
	says     string
}

// The places of releases, by name.
const (
	yarn1 = iota
	yarn4
	pnpm10
	pnpm11
	pnpm12
)

var unsureCases = []unsure{
	{name: "yarn 1 with no home directory", at: yarn1, homeless: true, says: "the home directory yarn reads its settings from"},
	{name: "a .yarnrc that cannot be read", at: yarn1, err: userYarnrc, says: "could not be read by this program"},
	{name: "a .yarnrc.yml yarn 1 looks into", at: yarn1, err: userYml, says: "could not be read by this program"},
	{name: "a .yarnrc.yml of another shape", at: yarn1, files: map[string]string{userYml: "- a list"},
		says: "holds a line this program does not read"},
	{name: "a global yarnrc of another shape", at: yarn1, files: map[string]string{p("/opt/prefix/etc/yarnrc"): "cafile"},
		vars: []string{"PREFIX=/opt/prefix"}, says: "holds a line this program does not read"},
	{name: "an .npmrc yarn 1 cannot be read through", at: yarn1, err: userNpmrc, says: "could not be read by this program"},
	{name: "cafile of null", at: yarn1, files: map[string]string{userNpmrc: "cafile=null"}, says: "is not a path"},
	{name: "cafile of a number", at: yarn1, files: map[string]string{userYarnrc: "cafile 5"}, says: "is not a path"},
	{name: "ca of true", at: yarn1, files: map[string]string{userYarnrc: "ca true"}, says: "holds an entry that is not text"},
	{name: "a userconfig that is not whole", at: yarn1, vars: []string{"npm_config_userconfig=u.npmrc"},
		says: `npm_config_userconfig is "u.npmrc", which yarn resolves against the directory`},
	{name: "a YARN_CONFIG that is not whole", at: yarn1, vars: []string{"YARN_CONFIG=yarn.conf"},
		says: `YARN_CONFIG is "yarn.conf", which yarn resolves against the directory`},
	{name: "yarn-path in the file YARN_CONFIG names", at: yarn1, vars: []string{"YARN_CONFIG=/etc/y.conf"},
		files: map[string]string{p("/etc/y.conf"): "yarn-path /opt/other.js"}, says: "makes it start the yarn at /opt/other.js"},

	{name: "yarn 4 with no home directory", at: yarn4, homeless: true, says: "the home directory yarn reads its settings from"},
	{name: "a .yarnrc.yml that cannot be read", at: yarn4, err: userYml, says: "could not be read by this program"},
	{name: "an enableStrictSsl of another word", at: yarn4, files: map[string]string{userYml: "enableStrictSsl: maybe"},
		says: "is neither true nor false, and yarn 4 stops on it"},
	{name: "a yarnPath and an ignorePath of another word", at: yarn4, vars: []string{"YARN_IGNORE_PATH=maybe"},
		files: map[string]string{userYml: "yarnPath: /opt/other.js"}, says: "makes it start the yarn at /opt/other.js"},
	{name: "a variable in a form nobody fills", at: yarn4, files: map[string]string{userYml: `httpsCaFilePath: "${X?}"`},
		says: "writes a variable in a form"},
	{name: "a variable that is not set", at: yarn4, files: map[string]string{userYml: `httpsCaFilePath: "${NONE}/corp.pem"`},
		says: "names no file"},
	{name: "a YARN_HTTPS_CA_FILE_PATH that is not whole", at: yarn4, vars: []string{"YARN_HTTPS_CA_FILE_PATH=corp.pem"},
		says: `YARN_HTTPS_CA_FILE_PATH is "corp.pem", which yarn resolves against the directory`},
	{name: "a list that cannot be read", at: yarn4, files: map[string]string{userYml: "httpsCaFilePath: /etc/ssl/corp.pem"},
		err: corpPEM, says: "could not be read by this program"},
	{name: "YARN_CA_FILE_PATH, which yarn 2 and 3 read", at: yarn4, vars: []string{"YARN_CA_FILE_PATH=/etc/ssl/corp.pem"},
		says: "is a setting yarn 4 does not know"},

	{name: "pnpm 10 with no home directory", at: pnpm10, homeless: true, says: "the home directory pnpm reads its settings from"},
	{name: "an .npmrc pnpm 10 cannot be read through", at: pnpm10, err: userNpmrc, says: "could not be read by this program"},
	{name: "a variable of a variable in a form nobody fills", at: pnpm10, vars: []string{"npm_config_cafile=${X?}"},
		says: "npm_config_cafile: it writes a variable in a form"},
	{name: "a variable of a variable that is not set", at: pnpm10, vars: []string{"npm_config_cafile=${NONE}"},
		says: "npm_config_cafile: it names a variable that is not set"},
	{name: "a prefix that is not whole", at: pnpm10, vars: []string{"npm_config_prefix=lib"}, says: "resolves against the directory"},
	{name: "an XDG_CONFIG_HOME that is not whole", at: pnpm10, vars: []string{"XDG_CONFIG_HOME=conf"},
		says: `XDG_CONFIG_HOME is "conf"`},
	{name: "a strict-ssl from a variable", at: pnpm10, files: map[string]string{userNpmrc: "strict-ssl=${STRICT}"},
		vars: []string{"STRICT=false"}, says: "its value comes from a variable"},
	{name: "a cafile of true", at: pnpm10, files: map[string]string{userNpmrc: "cafile=true"}, says: "is not a path"},

	{name: "pnpm 11 with no home directory", at: pnpm11, homeless: true, says: "the home directory pnpm reads its settings from"},
	{name: "pnpm 11 with a directory of its own and no home", at: pnpm11, homeless: true, vars: []string{"XDG_CONFIG_HOME=/etc/xdg"},
		says: "the home directory pnpm reads its settings from"},
	{name: "a config.yaml that cannot be read", at: pnpm11, err: pnpmYaml, says: "could not be read by this program"},
	{name: "a config.yaml of another shape", at: pnpm11, files: map[string]string{pnpmYaml: "{cafile: x}"},
		says: "holds a line this program does not read"},
	{name: "an npmrcAuthFile that is not whole", at: pnpm11, files: map[string]string{pnpmYaml: "npmrcAuthFile: u.npmrc"},
		says: "resolves against the directory"},
	{name: "an auth.ini that cannot be read", at: pnpm11, err: pnpmAuth, says: "could not be read by this program"},
	{name: "an .npmrc pnpm 11 cannot be read through", at: pnpm11, err: userNpmrc, says: "could not be read by this program"},
	{name: "a strictSsl of another word", at: pnpm11, files: map[string]string{pnpmYaml: "strictSsl: maybe"},
		says: "is neither true nor false, and what pnpm makes of it"},
	{name: "a strictSsl in quotes, which is a word", at: pnpm11, files: map[string]string{pnpmYaml: `strictSsl: "false"`},
		says: "is neither true nor false, and what pnpm makes of it"},
	{name: "a ca of true", at: pnpm11, files: map[string]string{userNpmrc: "ca=true"}, says: "holds an entry that is not text"},
	{name: "a list pnpm 11 names that cannot be read", at: pnpm11, err: corpPEM,
		files: map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}, says: "could not be read by this program"},
	{name: "a cafile in config.yaml from a variable", at: pnpm11, files: map[string]string{pnpmYaml: `cafile: "${CORP}"`},
		vars: []string{"CORP=/etc/ssl/corp.pem"}, says: "names a variable, and whether pnpm fills it there"},
	{name: "a cafile in config.yaml that is not whole", at: pnpm11, files: map[string]string{pnpmYaml: "cafile: corp.pem"},
		says: "resolves against the directory"},

	{name: "pnpm 12 with no home directory", at: pnpm12, homeless: true, says: "the home directory pnpm reads its settings from"},
	{name: "a PNPM_CONFIG_HOME that is not whole", at: pnpm12, vars: []string{"PNPM_CONFIG_HOME=conf"},
		says: `PNPM_CONFIG_HOME is "conf"`},
	{name: "a config.yaml pnpm 12 cannot be read through", at: pnpm12, err: pnpmYaml, says: "could not be read by this program"},
	{name: "an .npmrc pnpm 12 cannot be read through", at: pnpm12, err: userNpmrc, says: "could not be read by this program"},
	{name: "an .npmrc that is not UTF-8", at: pnpm12, files: map[string]string{userNpmrc: "cafile=\xff"}, says: "it is not UTF-8 text"},
	{name: "a cafile pnpm 12 would fill some other way", at: pnpm12, files: map[string]string{userNpmrc: "cafile=${X?}"},
		says: "writes a variable in a form"},
	{name: "a strict-ssl pnpm 12 takes from a variable", at: pnpm12, files: map[string]string{userNpmrc: "strict-ssl=${STRICT}"},
		vars: []string{"STRICT=false"}, says: "its value comes from a variable"},
	{name: "a strictSsl pnpm 12 does not know", at: pnpm12, files: map[string]string{pnpmYaml: "strictSsl: maybe"},
		says: "is neither true nor false, and what pnpm makes of it"},
	{name: "a list pnpm 12 names that cannot be read", at: pnpm12, err: corpPEM,
		files: map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}, says: "could not be read by this program"},
	{name: "a NODE_EXTRA_CA_CERTS that is not whole", at: pnpm12, vars: []string{"NODE_EXTRA_CA_CERTS=corp.pem"},
		says: `NODE_EXTRA_CA_CERTS is "corp.pem"`},
	{name: "a NODE_EXTRA_CA_CERTS that cannot be read", at: pnpm12, vars: []string{extraCorp}, err: corpPEM,
		says: "could not be read by this program"},
	{name: "SSL_CERT_DIR", at: pnpm12, vars: []string{"SSL_CERT_DIR=/etc/ssl/more"}, says: "SSL_CERT_DIR is set"},
	{name: "an SSL_CERT_FILE that is not whole", at: pnpm12, vars: []string{"SSL_CERT_FILE=corp.pem"},
		says: `SSL_CERT_FILE is "corp.pem"`},
}

// A SETTING THIS PROGRAM CANNOT ANSWER FOR IS SAID IN WORDS, whichever of the
// readings meets it. The canary is the measured table beside this one, where the
// same machines with ordinary settings get answers.
func TestASettingThatCannotBeFollowedIsUnknownWithAReason(t *testing.T) {
	b := newBench(t)
	for _, c := range unsureCases {
		t.Run(c.name, func(t *testing.T) {
			m := aMeasuredMachine(t, b, c.files)
			if c.err != "" {
				m.errs[c.err] = errors.New("it is on another host")
			}
			env := unixEnv(c.vars...)
			if c.homeless {
				env.Variables = c.vars
			}
			row := managersOf(m, env, [][]byte{b.leaf, b.inter}, unixNode).rows(dirsOf(releases...))[c.at]
			if letter(row) != 'U' || !strings.Contains(row.NotAssessed, c.says) || breachOf(row) != "" {
				t.Errorf("answered %c saying %q, want unknown saying %q (%s)", letter(row), row.NotAssessed, c.says, breachOf(row))
			}
		})
	}
}

// theOther is a release beside the five: Corepack, or a version nobody measured.
func theOther(command, name, version string) release {
	return release{p("/opt/other/bin/" + command), p("/opt/other/lib/dist/" + command + ".js"), name, version}
}

// COREPACK STARTS WHAT EACH PROJECT NAMES, so its yarn is answered only where
// every yarn answers alike, and its pnpm never - decided by the owner
// 2026-12-21. A RELEASE NOBODY MEASURED is said to be one, and pnpm 8 and 9 were.
func TestCorepackAndOtherReleasesAreAnsweredOnlyWhereItIsCertain(t *testing.T) {
	b := newBench(t)
	corepacksYarn := theOther("yarn", "corepack", "0.37.0")
	cases := []struct {
		starts release
		files  map[string]string
		want   byte
		says   string
	}{
		{corepacksYarn, nil, 'N', "it judges by node"},
		{corepacksYarn, map[string]string{userNpmrc: "strict-ssl=false"}, 'N', "it judges by node"},
		{corepacksYarn, map[string]string{userYarnrc: "cafile /etc/ssl/corp.pem"}, 'U', "names, is the list of yarn 1"},
		{corepacksYarn, map[string]string{userYarnrc: "strict-ssl false"}, 'U', "turns the check off for yarn 1"},
		{corepacksYarn, map[string]string{userYarnrc: "cafile"}, 'U', "holds a line this program does not read"},
		{corepacksYarn, map[string]string{userYml: "httpsCaFilePath: /etc/ssl/corp.pem"}, 'U', "names, is the list of yarn 4"},
		{corepacksYarn, map[string]string{userYml: "enableStrictSsl: maybe"}, 'U', "is neither true nor false"},
		{corepacksYarn, map[string]string{userYml: "caFilePath: /etc/ssl/corp.pem"}, 'U', "names the list of yarn 2 and yarn 3"},
		{theOther("pnpm", "corepack", "0.37.0"), nil, 'U', "pnpm 12 this machine's own store"},
		{theOther("yarn", "@yarnpkg/cli-dist", "3.8.7"), nil, 'U', "the settings of yarn 1 and yarn 4 alone"},
		{theOther("yarn", "yarn", "2.4.3"), nil, 'U', "the settings of yarn 1 and yarn 4 alone"},
		{theOther("pnpm", "pnpm", "7.33.7"), nil, 'U', "the settings of pnpm 8 to 12 alone"},
		{theOther("pnpm", "pnpm", "13.0.0"), nil, 'U', "the settings of pnpm 8 to 12 alone"},
		{theOther("pnpm", "pnpm", "8.15.9"), map[string]string{userNpmrc: "cafile=/etc/ssl/corp.pem"}, 'T', ""},
		{theOther("pnpm", "pnpm", "9.15.9"), map[string]string{userNpmrc: "strict-ssl=false"}, 'V', "strict-ssl is false"},
	}
	for _, c := range cases {
		m := machineWith(c.starts)
		for path, text := range c.files {
			m.files[path] = text
		}
		m.files[corpPEM] = pemOf(b.root)
		rows := managersOf(m, unixEnv(), [][]byte{b.leaf, b.inter}, unixNode).rows(dirsOf(c.starts))
		if len(rows) != 1 || letter(rows[0]) != c.want || !strings.Contains(rows[0].NotAssessed, c.says) {
			t.Errorf("%s %s with %v gave %+v, want %c saying %q", c.starts.name, c.starts.version, c.files, rows, c.want, c.says)
		}
	}
}

// WITHOUT A node NOTHING RUNS yarn OR pnpm 11, and pnpm 12 never needed one.
func TestOnlyPnpm12NeedsNoNode(t *testing.T) {
	m := machineWith(releases...)
	delete(m.files, unixNode)
	for i, row := range managersOf(m, unixEnv(), nil).rows(dirsOf(releases...)) {
		if i == pnpm12 {
			if letter(row) != 'P' {
				t.Errorf("pnpm 12 without node gave %+v", row)
			}
			continue
		}
		if row.NotAssessed != noNode {
			t.Errorf("%s without node says %q", row.Instance, row.NotAssessed)
		}
	}
}

// NODE_TLS_REJECT_UNAUTHORIZED=0 REACHES NONE OF THEM - S45. The node row checks
// nothing, so each is judged by the lists that node would use, and pnpm 12 by
// the platform's store as ever.
func TestANodeThatChecksNothingLeavesTheManagersChecking(t *testing.T) {
	b := newBench(t)
	var calls []call
	m := machineWith(releases...)
	m.run = replying(probe.Output{Stdout: answerOf(t, "v26.9.0", [][]byte{b.root}, nil, nil)}, nil, &calls)
	run := managersOf(m, unixEnv("NODE_TLS_REJECT_UNAUTHORIZED=0"), [][]byte{b.leaf, b.inter})
	run.env.RejectUnauthorized = "0"
	node := report.TrustStore{Runtime: report.RuntimeNode, Instance: unixNode, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin, NotAssessed: "it checks no certificate",
		VerificationOff: &report.VerificationOff{Setting: "NODE_TLS_REJECT_UNAUTHORIZED"}}
	run.nodes = []report.TrustStore{node}
	var got strings.Builder
	for _, row := range run.rows(dirsOf(releases...)) {
		got.WriteByte(letter(row))
		if letter(row) == 'T' && row.StoreForm != report.StoreBuiltin {
			t.Errorf("%s is judged by %+v, want the node's own list", row.Instance, row)
		}
	}
	if got.String() != "TTTTP" {
		t.Errorf("the five answered %s, want TTTTP", got.String())
	}
}

// yarn 1 RUN BY root KEEPS ITS FILES UNDER /usr/local/share, reads ~ as that and
// ${HOME} as the real home, and looks there last - S45.
func TestYarn1OfRootReadsAnotherHome(t *testing.T) {
	b := newBench(t)
	shared := p(rootsHome)
	for name, files := range map[string]map[string]string{
		"its own file":          {filepath.Join(shared, ".yarnrc"): "cafile /etc/ssl/corp.pem", userYarnrc: "cafile /etc/ssl/other.pem"},
		"~ in the user's file":  {filepath.Join(shared, ".npmrc"): "cafile=~/corp.pem", filepath.Join(shared, "corp.pem"): "{PEM}"},
		"${HOME}, the real one": {filepath.Join(shared, ".npmrc"): "cafile=${HOME}/corp.pem", homePEM: "{PEM}"},
		"the real home last":    {userNpmrc: "cafile=/etc/ssl/corp.pem"},
	} {
		run := managersOf(aMeasuredMachine(t, b, files), unixEnv(), [][]byte{b.leaf, b.inter}, unixNode)
		run.env.Root = true
		if row := run.rows(dirsOf(releases...))[yarn1]; letter(row) != 'T' {
			t.Errorf("%s: root's yarn 1 gave %+v", name, row)
		}
	}
}
