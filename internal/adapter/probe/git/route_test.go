package git

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// thisServer is the address the settings below are matched against.
var thisServer = probe.Target{URL: "https://git.corp.example/"}

// WHICH http.proxy GIT TAKES FOR AN ADDRESS - ADR191. The one whose URL names
// more of the host wins wherever it stands, two that match alike go to the later
// one, and a URL this run cannot compare with a repository is left open.
func TestTheProxyIsTheOneGitWouldPickForTheAddress(t *testing.T) {
	userFile := filepath.FromSlash("/home/jdoe/.gitconfig")
	const general = "[http]\n\tproxy = http://general.example:1\n"
	own := func(setting, value string) *proxy.OwnProxy {
		return &proxy.OwnProxy{Value: value, Setting: setting, File: userFile}
	}
	scoped := func(url, value string) string { return "[http \"" + url + "\"]\n\tproxy = " + value + "\n" }
	open := func(url string) string {
		return userFile + " sets http." + url + ".proxy, and whether that is for the address git asks for is not known here"
	}
	for _, c := range []struct {
		name, config string
		want         *proxy.OwnProxy
		why          string
	}{
		{"nothing", "[http]\n\tsslVerify = true\n", nil, ""},
		{"for every address", general, own("http.proxy", "http://general.example:1"), ""},
		{"set to nothing", "[http]\n\tproxy =\n", own("http.proxy", ""), ""},
		{"set for this server, before the general one", scoped("https://git.corp.example", "http://one.example:1") + general,
			own("http.https://git.corp.example.proxy", "http://one.example:1"), ""},
		{"written with its port and in capitals", scoped("HTTPS://Git.Corp.Example:0443/", "http://one.example:1"),
			own("http.HTTPS://Git.Corp.Example:0443/.proxy", "http://one.example:1"), ""},
		{"a pattern beside a name, and the name says more", scoped("https://git.corp.example", "http://name.example:1") +
			scoped("https://*.corp.example", "http://pattern.example:1"),
			own("http.https://git.corp.example.proxy", "http://name.example:1"), ""},
		{"a pattern alone", scoped("https://*.corp.example", "http://pattern.example:1"),
			own("http.https://*.corp.example.proxy", "http://pattern.example:1"), ""},
		{"a pattern of another length", scoped("https://*.example", "http://pattern.example:1"), nil, ""},
		{"twice, and the later one wins", general + "[http]\n\tproxy = http://later.example:1\n",
			own("http.proxy", "http://later.example:1"), ""},
		{"for another server", scoped("https://hub.corp.example", "http://one.example:1"), nil, ""},
		{"for another port", scoped("https://git.corp.example:8443", "http://one.example:1"), nil, ""},
		{"for another scheme", scoped("http://git.corp.example", "http://one.example:1"), nil, ""},
		{"for one repository of this server", general + scoped("https://git.corp.example/team", "http://one.example:1"),
			nil, open("https://git.corp.example/team")},
		{"for one user of it, whose password is not repeated", scoped("https://jdoe:hunter2@git.corp.example", "http://one.example:1"),
			nil, open("https://git.corp.example")},
		{"for a URL git may read and this program does not", scoped("https://git.corp.example:port", "http://one.example:1"),
			nil, open("https://git.corp.example:port")},
		{"for one with no scheme that may be read either way", scoped("%git.corp.example", "http://one.example:1"),
			nil, open("<url>")},
		{"open for a pattern, and settled by the name", scoped("https://*.corp.example/team", "http://open.example:1") +
			scoped("https://git.corp.example", "http://one.example:1"),
			own("http.https://git.corp.example.proxy", "http://one.example:1"), ""},
		{"with no value at all", "[http]\n\tproxy\n", nil, userFile + " sets http.proxy with no value, and git stops there"},
	} {
		got, why := proxyFor(userConfig(t, c.config, nil), thisServer)
		if !reflect.DeepEqual(got, c.want) || why != c.why {
			t.Errorf("%s:\n got %+v %q\nwant %+v %q", c.name, got, why, c.want, c.why)
		}
	}
}

// A PROXY GIT READS UNDER A CONDITION is not settled here, and neither is a
// configuration that could not be read.
func TestAProxyThatDependsOnWhereGitRunsIsLeftOpen(t *testing.T) {
	settings := userConfig(t, "[includeIf \"gitdir:/work/\"]\n\tpath = /etc/work\n",
		map[string]string{"/etc/work": "[http]\n\tproxy = http://work.example:1\n"})
	if got, why := proxyFor(settings, thisServer); got != nil || why == "" {
		t.Errorf("under a condition: %+v %q", got, why)
	}
	if got, why := proxyFor(Settings{Conditional: map[string]string{"": "a condition"}}, thisServer); got != nil || why != "a condition" {
		t.Errorf("under a condition for every key: %+v %q", got, why)
	}
	if got, why := proxyFor(Settings{Unreadable: "no reading"}, thisServer); got != nil || why != "no reading" {
		t.Errorf("a configuration that could not be read: %+v %q", got, why)
	}
	plain := userConfig(t, "[http \"http://git.corp.example:80\"]\n\tproxy = http://one.example:1\n", nil)
	if got, why := proxyFor(plain, probe.Target{URL: "http://git.corp.example/"}); got == nil || why != "" {
		t.Errorf("an address asked for over http: %+v %q", got, why)
	}
	if got, why := proxyFor(Settings{}, probe.Target{URL: "https://[::1"}); got != nil || why == "" {
		t.Errorf("an address that could not be compared: %+v %q", got, why)
	}
}

// THE ROW IS ABOUT THE git A TYPED COMMAND STARTS, and a setting given in a
// variable is named by it.
func TestTheProgramCarriesWhatItsConfigurationSays(t *testing.T) {
	source := sourceOf(map[string]string{"/usr/bin/git": "ELF", "/home/jdoe/.gitconfig": "[http]\n\tproxy = http://file.example:1\n"})
	env := withHome(func(e *Environment) {
		e.Commands = []Command{{Key: "http.proxy", Value: "http://variable.example:1"}}
	})
	got := Programs(source, []string{"/usr/local/bin", "/usr/bin"}, env, thisServer)
	if len(got) != 1 || got[0].Name != "git" || got[0].Habit != proxy.HabitGit || got[0].Own == nil ||
		got[0].Own.Value != "http://variable.example:1" || got[0].Own.File != "" || got[0].Own.Setting == "http.proxy" {
		t.Errorf("a proxy given in a variable: %+v", got)
	}
	if got := Programs(source, []string{"/usr/local/bin"}, env, thisServer); got != nil {
		t.Errorf("a machine without git has %+v", got)
	}
}
