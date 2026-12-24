package curl

import (
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// WHAT curl'S CONFIGURATION FILE SAYS ABOUT PROXIES, in every spelling the tool
// takes, and only where curl 7 and curl 8 make the same of it - ADR191. Each
// refused row is the twin of one that is read.
func TestTheProxyIsReadOutOfTheConfigurationFile(t *testing.T) {
	const p = "http://proxy.example:8080"
	named := func(option, value string) proxySaid { return proxySaid{proxy: optionSet{option, value}} }
	unsettled := func(line string) proxySaid {
		return proxySaid{why: "line " + line + " of it may name a proxy in a way this program could not settle"}
	}
	for _, c := range []struct {
		name, file string
		want       proxySaid
	}{
		{"nothing about proxies", "silent\nuser-agent = \"x\"\n", proxySaid{}},
		{"an equals sign", "proxy = " + p + "\n", named("proxy", p)},
		{"a colon and no space", "proxy:" + p, named("proxy", p)},
		{"white space alone", "proxy " + p + " and more\n", named("proxy", p)},
		{"with its dashes", "--proxy " + p + "\n", named("proxy", p)},
		{"with its dashes and an equals sign", "--proxy=" + p + "\n", named("proxy", p)},
		{"the short form", "-x " + p + "\r\n", named("proxy", p)},
		{"the short form with nothing between", "-xproxy.example:8080\n", named("proxy", "proxy.example:8080")},
		{"in quotes", "proxy = \"" + p + "\" # note\n", named("proxy", p)},
		{"in quotes with signs taken as themselves", `proxy = "http:\/\/proxy.example\t:8080"`, named("proxy", "http://proxy.example\t:8080")},
		{"a kind of its own", "socks5-hostname = proxy.example:1080\n", named("socks5-hostname", "socks5h://proxy.example:1080")},
		{"set to nothing", "proxy = \"\"\n", named("proxy", "")},
		{"the last one", "proxy = first.example\nsocks5 = second.example\n", named("socks5", "socks5://second.example")},
		{"a comment", "# proxy = " + p + "\n", proxySaid{}},
		{"after the options people keep there", "-sS\nlocation\n--cacert C:/ca.pem\nproxy = " + p, named("proxy", p)},
		{"the exceptions beside it", "proxy = " + p + "\nnoproxy = \"a.example,b.example\"\n",
			proxySaid{proxy: optionSet{"proxy", p}, except: optionSet{"noproxy", "a.example,b.example"}}},

		{"after an option this program does not know", "retry-connrefused\nproxy = " + p + "\n", unsettled("2")},
		{"after a switch given a value", "silent = 1\nproxy = " + p + "\n", unsettled("2")},
		{"after an option left without its value", "user-agent\nproxy = " + p + "\n", unsettled("2")},
		{"with no value", "proxy\n", unsettled("1")},
		{"in single quotes, which are part of the value", "proxy = '" + p + "'\n", unsettled("1")},
		{"in a run of short options", "-sx " + p + "\n", unsettled("1")},
		{"cut short, as curl 7 takes it", "nopro = a.example\n", unsettled("1")},
		{"another proxy before this one", "preproxy = " + p + "\n", unsettled("1")},
		{"filled from a variable", "expand-proxy = \"{{P}}\"\n", unsettled("1")},
		{"beside a NUL", "proxy = " + p + "\x00\n", unsettled("1")},
		{"in a file larger than this program reads", "proxy = " + p + "\n#" + strings.Repeat("x", configLimit), unsettled("1")},
	} {
		got := proxiesIn([]byte(c.file))
		if got.why != "" {
			got = proxySaid{why: got.why}
		}
		if got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	for _, text := range []string{"config = more.txt\n", "next\n", "-K more.txt\n", "-:\n", "expand-config = \"{{F}}\"\n"} {
		const opens = "line 2 of it may lead to another file or start another set of options"
		if got := proxiesIn([]byte("proxy = " + p + "\n" + text)); !strings.HasPrefix(got.why, opens) {
			t.Errorf("%q beside a proxy: %+v", text, got)
		}
	}
}

// THE ROW IS ABOUT THE curl A TYPED COMMAND STARTS, with the file its own search
// finds first.
func TestTheProgramCarriesWhatItsConfigurationFileSays(t *testing.T) {
	profile := hostSpelling(`C:\Users\jdoe`)
	curlrc := filepath.Join(profile, ".curlrc")
	env := Environment{Platform: "windows", Homes: map[string]string{"USERPROFILE": profile}}
	on := func(config string) file.Source {
		opened := 0
		return func(path string) (io.ReadCloser, error) {
			switch filepath.Clean(path) {
			case system32Curl, gitBinCurl:
				return io.NopCloser(strings.NewReader("MZ")), nil
			case curlrc:
				if opened++; config == "gone" && opened > 1 {
					return nil, errors.New("gone")
				}
				if config != "" {
					return io.NopCloser(strings.NewReader(config)), nil
				}
			}
			return nil, errors.New("no such file")
		}
	}
	row := func(p proxy.Program) []proxy.Program {
		p.Name, p.Path, p.Habit = "curl", system32Curl, proxy.HabitCurl
		return []proxy.Program{p}
	}
	for _, c := range []struct {
		name, config string
		want         []proxy.Program
	}{
		{"no configuration file", "", row(proxy.Program{})},
		{"one about nothing here", "silent\n", row(proxy.Program{})},
		{"one with a proxy and its exceptions", "proxy = proxy.example:8080\nnoproxy = a.example\n", row(proxy.Program{
			Own:        &proxy.OwnProxy{Value: "proxy.example:8080", Setting: "proxy", File: curlrc},
			Exceptions: &proxy.OwnExceptions{List: "a.example", Setting: "noproxy", File: curlrc}})},
		{"one that leads elsewhere", "config = more.txt\n", row(proxy.Program{Unread: "curl reads its configuration from " + curlrc +
			", and line 1 of it may lead to another file or start another set of options, which this program does not follow"})},
		{"one that cannot be read", "gone", row(proxy.Program{Unread: "curl reads its configuration from " + curlrc +
			", which could not be read here: gone"})},
	} {
		if got := Programs(on(c.config), []string{winSystem32, gitBin}, env); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	if got := Programs(on(""), []string{profile}, env); got != nil {
		t.Errorf("a machine without curl has %+v", got)
	}
	// A place on another machine is not looked into, so nothing is said about it.
	away := func(path string) (io.ReadCloser, error) {
		if filepath.Clean(path) == system32Curl {
			return io.NopCloser(strings.NewReader("MZ")), nil
		}
		return nil, &file.RemotePath{Path: path}
	}
	if got := Programs(away, []string{winSystem32}, env); len(got) != 1 || !strings.Contains(got[0].Unread, "not on this machine") {
		t.Errorf("a configuration on another machine: %+v", got)
	}
}
