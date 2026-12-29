package node

import (
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// told is what a row was told about proxies, in one line: the setting, its file
// and its value, the exceptions beside it, or why it was not settled.
func told(p proxy.Program) string {
	place := func(setting, file string) string {
		if file == "" {
			return setting
		}
		return setting + " in " + filepath.ToSlash(file)
	}
	var said []string
	if p.Own != nil {
		said = append(said, strings.TrimSuffix(place(p.Own.Setting, p.Own.File)+" = "+p.Own.Value, " "))
	}
	if p.Exceptions != nil {
		said = append(said, "except "+place(p.Exceptions.Setting, p.Exceptions.File)+" = "+p.Exceptions.List)
	}
	if p.Follows {
		said = append(said, "follows")
	}
	if p.Unread != "" {
		said = append(said, "? "+filepath.ToSlash(p.Unread))
	}
	return strings.Join(said, ", ")
}

// routeCase is one program with its settings for a proxy, and what its row is
// told. The programs are the npm of the node image and the five releases of
// probe S45, by their places.
type routeCase struct {
	name  string
	at    int
	http  bool
	files map[string]string
	vars  []string
	want  string
}

// theNpm is npm's place, beside the ones of the five releases.
const theNpm = pnpm12 + 1

const (
	corp  = "http://corp.example:8080"
	other = "http://other.example:3128"
)

var routeCases = []routeCase{
	{name: "npm told nothing", at: theNpm},
	{name: "npm's own key", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "npm's other key, for https too", at: theNpm, files: map[string]string{userNpmrc: "proxy=" + corp},
		want: "proxy in /home/jdoe/.npmrc = " + corp},
	{name: "both keys, whichever place is higher", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		vars: []string{"npm_config_proxy=" + other}, want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "a variable over the file", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		vars: []string{"npm_config_https_proxy=" + other}, want: "npm_config_https_proxy = " + other},
	{name: "a value filled from a variable", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=${CORP}"},
		vars: []string{"CORP=" + corp}, want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "a value in a form nobody fills", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=${CORP?}"},
		want: "? https-proxy in /home/jdoe/.npmrc names a variable as ${NAME?}"},
	{name: "a value npm throws away leaves the lower place", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=nowhere",
		p("/usr/local/etc/npmrc"): "https-proxy=" + corp}, want: "https-proxy in /usr/local/etc/npmrc = " + corp},
	{name: "a key left empty leaves the lower place", at: theNpm, files: map[string]string{userNpmrc: "https-proxy=",
		p("/usr/local/etc/npmrc"): "https-proxy=" + corp}, want: "https-proxy in /usr/local/etc/npmrc = " + corp},
	{name: "false says nothing to npm", at: theNpm, files: map[string]string{userNpmrc: "proxy=false\nhttps-proxy=false"}},
	{name: "the exceptions beside it", at: theNpm, files: map[string]string{userNpmrc: "proxy=" + corp + "\nnoproxy=a.example,b.example"},
		want: "proxy in /home/jdoe/.npmrc = " + corp + ", except noproxy in /home/jdoe/.npmrc = a.example,b.example"},
	{name: "every address left out", at: theNpm, files: map[string]string{userNpmrc: "proxy=" + corp + "\nnoproxy=true"},
		want: "noproxy in /home/jdoe/.npmrc ="},

	{name: "yarn 1's own key", at: yarn1, files: map[string]string{userYarnrc: "https-proxy \"" + corp + "\""},
		want: "https-proxy in /home/jdoe/.yarnrc = " + corp},
	{name: "yarn 1 reads npm's file too", at: yarn1, files: map[string]string{userNpmrc: "proxy=" + corp},
		want: "proxy in /home/jdoe/.npmrc = " + corp},
	{name: "yarn 1 told to use none", at: yarn1, files: map[string]string{userYarnrc: "https-proxy false\nproxy \"" + corp + "\""},
		want: "https-proxy in /home/jdoe/.yarnrc ="},
	{name: "yarn 1's false in the other key says nothing for https", at: yarn1, files: map[string]string{userYarnrc: "proxy false"}},
	{name: "and means none for http", at: yarn1, http: true, files: map[string]string{userYarnrc: "proxy false"},
		want: "proxy in /home/jdoe/.yarnrc ="},
	{name: "true is no proxy", at: yarn1, files: map[string]string{userYarnrc: "https-proxy true"},
		want: "? https-proxy in /home/jdoe/.yarnrc is true, which names no proxy"},
	{name: "a number is none either", at: yarn1, files: map[string]string{userYarnrc: "https-proxy 8080"},
		want: "? https-proxy in /home/jdoe/.yarnrc is not the address of a proxy"},
	{name: "a .yarnrc yarn 1 cannot be read through", at: yarn1, files: map[string]string{userYml: "- a list"},
		want: "? /home/jdoe/.yarnrc.yml holds a line this program does not read"},

	{name: "yarn 4's own key", at: yarn4, files: map[string]string{userYml: "httpsProxy: \"" + corp + "\"\nhttpProxy: \"" + other + "\""},
		want: "httpsProxy in /home/jdoe/.yarnrc.yml = " + corp},
	{name: "yarn 4's key for http", at: yarn4, http: true, files: map[string]string{userYml: "httpsProxy: \"" + corp + "\"\nhttpProxy: \"" +
		other + "\""}, want: "httpProxy in /home/jdoe/.yarnrc.yml = " + other},
	{name: "yarn 4's own variable", at: yarn4, vars: []string{"YARN_HTTPS_PROXY=" + corp}, want: "YARN_HTTPS_PROXY = " + corp},
	{name: "yarn 4 told false", at: yarn4, files: map[string]string{userYml: "httpsProxy: false"}},
	{name: "yarn 4 told true", at: yarn4, vars: []string{"YARN_HTTPS_PROXY=true"}, want: "? YARN_HTTPS_PROXY is true, which names no proxy"},
	{name: "yarn 4 told nothing", at: yarn4, files: map[string]string{userYml: "httpProxy: \"" + other + "\""}},
	{name: "a proxy for some hosts", at: yarn4, files: map[string]string{userYml: "networkSettings:\n  \"*.corp.example\":\n    httpsProxy: \"" +
		corp + "\"\n"}, want: "? networkSettings in /home/jdoe/.yarnrc.yml gives some hosts a proxy of their own"},
	{name: "a value from a variable that is not set", at: yarn4, files: map[string]string{userYml: "httpsProxy: \"${NONE}\""},
		want: "? httpsProxy in /home/jdoe/.yarnrc.yml names a variable that is not set, and yarn 4 stops on it"},
	{name: "a value in a form yarn 4 alone knows", at: yarn4, files: map[string]string{userYml: "httpsProxy: \"${X?}\""},
		want: "? httpsProxy in /home/jdoe/.yarnrc.yml: "},
	{name: "a yarn started in its place", at: yarn4, files: map[string]string{userYml: "yarnPath: /opt/other.js"},
		want: "? yarnPath in /home/jdoe/.yarnrc.yml makes it start the yarn at /opt/other.js"},
	{name: "a .yarnrc.yml of another shape", at: yarn4, files: map[string]string{userYml: "- a list"},
		want: "? /home/jdoe/.yarnrc.yml holds a line this program does not read"},

	{name: "pnpm 10's own key", at: pnpm10, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "pnpm 10 asks one more key for http", at: pnpm10, http: true, files: map[string]string{userNpmrc: "http-proxy=" + other +
		"\nhttps-proxy=" + corp}, want: "http-proxy in /home/jdoe/.npmrc = " + other},
	{name: "pnpm 10 told to use none", at: pnpm10, files: map[string]string{userNpmrc: "proxy=false"},
		want: "proxy in /home/jdoe/.npmrc ="},
	{name: "pnpm 10's two spellings of the exceptions", at: pnpm10, files: map[string]string{userNpmrc: "proxy=" + corp +
		"\nnoproxy=b.example\nno-proxy=a.example"},
		want: "proxy in /home/jdoe/.npmrc = " + corp + ", except no-proxy in /home/jdoe/.npmrc = a.example"},
	{name: "an .npmrc pnpm 10 cannot be read through", at: pnpm10, files: map[string]string{userNpmrc: "https-proxy=${CORP?}"},
		want: "? https-proxy in /home/jdoe/.npmrc: it writes a variable in a form"},

	{name: "pnpm 11's own file", at: pnpm11, files: map[string]string{pnpmYaml: "httpsProxy: " + corp + "\nnoProxy: a.example"},
		want: "httpsProxy in /home/jdoe/.config/pnpm/config.yaml = " + corp + ", except noProxy in /home/jdoe/.config/pnpm/config.yaml = a.example"},
	{name: "pnpm 11's own variable", at: pnpm11, files: map[string]string{pnpmYaml: "httpsProxy: " + corp},
		vars: []string{"pnpm_config_https_proxy=" + other}, want: "pnpm_config_https_proxy = " + other},
	{name: "pnpm 11 and npm's file", at: pnpm11, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "pnpm 11 told to use none", at: pnpm11, files: map[string]string{pnpmYaml: "proxy: false"},
		want: "proxy in /home/jdoe/.config/pnpm/config.yaml ="},
	{name: "a config.yaml pnpm 11 cannot be read through", at: pnpm11, files: map[string]string{pnpmYaml: "{proxy: x}"},
		want: "? /home/jdoe/.config/pnpm/config.yaml holds a line this program does not read"},

	{name: "pnpm 12's own file", at: pnpm12, files: map[string]string{pnpmYaml: "httpsProxy: " + corp},
		want: "httpsProxy in /home/jdoe/.config/pnpm/config.yaml = " + corp},
	{name: "pnpm 12 and npm's file", at: pnpm12, files: map[string]string{userNpmrc: "https-proxy=" + corp},
		want: "https-proxy in /home/jdoe/.npmrc = " + corp},
	{name: "a directory pnpm 12 finds by where it is started", at: pnpm12, vars: []string{"PNPM_CONFIG_HOME=conf"},
		want: "? PNPM_CONFIG_HOME is \"conf\""},
}

// routeOf is the row of one program on a machine that has it and a node.
func routeOf(t *testing.T, m npmMachine, env Environment, dirs []string, name string) proxy.Program {
	t.Helper()
	var found []proxy.Program
	for _, p := range Programs(m.ports(), dirs, env) {
		if p.Name == name {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d rows for %s", len(found), name)
	}
	return found[0]
}

// machineOf is a machine with node and the one program of a case.
func machineOf(at int) (m npmMachine, dirs []string, name string) {
	if at == theNpm {
		return unixMachine(), unixDirs, "npm"
	}
	r := releases[at]
	return machineWith(r), dirsOf(r), strings.TrimSuffix(filepath.Base(r.launcher), ".cmd")
}

// WHICH PROXY EACH PROGRAM IS TOLD TO USE BY ITS OWN SETTINGS, by the readings
// of the released packages - ADR191. The canary is in the table: the same line
// means other things to the releases beside each other.
func TestEachProgramIsToldItsProxyByItsOwnSettings(t *testing.T) {
	habits := map[int]proxy.Habit{theNpm: proxy.HabitNpm, yarn1: proxy.HabitYarnClassic, yarn4: proxy.HabitYarnModern,
		pnpm10: proxy.HabitPnpm, pnpm11: proxy.HabitPnpm, pnpm12: proxy.HabitPnpm}
	for _, c := range routeCases {
		t.Run(c.name, func(t *testing.T) {
			m, dirs, name := machineOf(c.at)
			maps.Copy(m.files, c.files)
			env := unixEnv(c.vars...)
			env.Target = probe.Target{URL: "https://registry.test/"}
			if c.http {
				env.Target.URL = "http://registry.test/"
			}
			p := routeOf(t, m, env, dirs, name)
			got := told(p)
			if p.Habit != habits[c.at] || got != c.want && (!strings.HasPrefix(c.want, "? ") || !strings.HasPrefix(got, c.want)) {
				t.Errorf("%s was told\n%s\nwant\n%s", name, got, c.want)
			}
		})
	}
}

// A PROGRAM THIS ONE CANNOT PLACE IS SAID IN WORDS, and so is one whose release
// nobody measured.
func TestAProgramThatCannotBePlacedHasNoProxyOfItsOwn(t *testing.T) {
	older := unixMachine()
	older.files[filepath.Join(unixNpmDir, "package.json")] = `{"name":"npm","version":"6.14.0"}`
	homeless := func(m npmMachine, dirs []string, name string) string {
		return told(routeOf(t, m, Environment{Platform: "linux"}, dirs, name))
	}
	npm, npmDirs, _ := machineOf(theNpm)
	unreadable := unixMachine()
	unreadable.errs[userNpmrc] = errors.New("it is on another host")
	for _, c := range []struct{ name, got, want string }{
		{"an npm before 8", told(routeOf(t, older, unixEnv(), unixDirs, "npm")), "? npm 6.14.0"},
		{"an npm with no home directory", homeless(npm, npmDirs, "npm"), "? userconfig is"},
		{"an .npmrc on another host", told(routeOf(t, unreadable, unixEnv(), unixDirs, "npm")), "? /home/jdoe/.npmrc could not be read by this program"},
	} {
		if !strings.HasPrefix(c.got, c.want) {
			t.Errorf("%s was told %q, want %q first", c.name, c.got, c.want)
		}
	}
	for _, c := range []struct {
		command string
		other   release
		want    string
	}{
		{"yarn", theOther("yarn", "corepack", "0.40.0"), "? Corepack starts the yarn each project names"},
		{"yarn", theOther("yarn", "@yarnpkg/cli-dist", "3.8.7"), "? "},
		{"pnpm", theOther("pnpm", "corepack", "0.40.0"), "? Corepack starts the pnpm each project names"},
		{"pnpm", theOther("pnpm", "pnpm", "7.33.7"), "? "},
	} {
		got := told(routeOf(t, machineWith(c.other), unixEnv(), dirsOf(c.other), c.command))
		if !strings.HasPrefix(got, c.want) || c.want == "? " && !strings.Contains(got, c.other.version) {
			t.Errorf("%s %s was told %q", c.other.name, c.other.version, got)
		}
	}
	// Without a node only pnpm 12, which is a program of its own, is answered for.
	for at, answered := range map[int]bool{theNpm: false, yarn1: false, yarn4: false, pnpm10: false, pnpm12: true} {
		m, dirs, name := machineOf(at)
		delete(m.files, unixNode)
		if at == theNpm {
			dirs = unixDirs
		}
		if got := told(routeOf(t, m, unixEnv(), dirs, name)); (got == "") != answered {
			t.Errorf("%s without a node was told %q", name, got)
		}
	}
	// A launcher of a shape nobody knows.
	m, dirs, name := machineOf(yarn1)
	m.links = map[string]string{}
	m.files[releases[yarn1].launcher] = "#!/bin/sh\nexec something\n"
	if got := told(routeOf(t, m, unixEnv(), dirs, name)); !strings.HasPrefix(got, "? ") {
		t.Errorf("a yarn of an unknown shape was told %q", got)
	}
}

// NODE READS THE VARIABLES ONLY WHEN IT IS TOLD TO, by the variable or by the
// option, and where the two disagree nothing is claimed - ADR191.
func TestNodeFollowsTheVariablesOnlyWhenToldTo(t *testing.T) {
	for _, c := range []struct{ name, variable, options, want string }{
		{"told nothing", "", "", ""},
		{"by the variable", "NODE_USE_ENV_PROXY=1", "", "follows"},
		{"by another word in it", "NODE_USE_ENV_PROXY=true", "", ""},
		{"by the option", "", "--use-env-proxy", "follows"},
		{"by the option with other signs", "", "--max-old-space-size=4096 --use_env_proxy", "follows"},
		{"switched off by the option", "", "--no-use-env-proxy", ""},
		{"switched on and off", "NODE_USE_ENV_PROXY=1", "--no-use-env-proxy",
			"follows, ? NODE_OPTIONS holds --no-use-env-proxy, and which of the two switches wins was not measured"},
		{"options Node refuses", "", "\"--use-env-proxy", "? "},
	} {
		env := unixEnv(c.variable)
		env.Options = c.options
		p := routeOf(t, unixMachine(), env, unixDirs, "node")
		if got := told(p); got != c.want && (c.want != "? " || !strings.HasSuffix(got, "which Node refuses to start with")) ||
			p.Habit != proxy.HabitNode {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := Programs(npmMachine{}.ports(), unixDirs, unixEnv()); got != nil {
		t.Errorf("a machine without any of them has %+v", got)
	}
}
