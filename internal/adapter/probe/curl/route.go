package curl

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// WHICH PROXY curl'S CONFIGURATION FILE NAMES - ADR191, for the row that says
// where curl goes for this address.
//
// ONLY A CERTAIN ANSWER COUNTS, as for insecure. curl 8 stops at a line it
// cannot use and curl 7 passes over it, so a proxy written after a line this
// program does not know is one curl may never reach. The lines known here are
// the ones people keep in this file, and a file with others has a sentence.

// Programs is the curl a typed command starts, with what its configuration file
// says about proxies, and nothing when there is no curl.
func Programs(source file.Source, pathDirs []string, env Environment) []proxy.Program {
	hits := probe.OnPath(source, pathDirs, "curl.exe", "curl")
	if len(hits) == 0 {
		return nil
	}
	p := proxy.Program{Name: "curl", Path: hits[0].Path, Habit: proxy.HabitCurl}
	path, unread := configFile(source, configCandidates(configOrderOn(env.Platform), env.Homes, env.Account, p.Path))
	switch {
	case unread != "":
		p.Unread = unread
		return []proxy.Program{p}
	case path == "":
		return []proxy.Program{p}
	}
	data, err := readConfig(source, path)
	if err != nil {
		p.Unread = fmt.Sprintf("curl reads its configuration from %s, which could not be read here: %v", path, err)
		return []proxy.Program{p}
	}
	said := proxiesIn(data)
	if said.why != "" {
		p.Unread = "curl reads its configuration from " + path + ", and " + said.why
		return []proxy.Program{p}
	}
	if said.proxy.option != "" {
		p.Own = &proxy.OwnProxy{Value: said.proxy.value, Setting: said.proxy.option, File: path}
	}
	if said.except.option != "" {
		p.Exceptions = &proxy.OwnExceptions{List: said.except.value, Setting: said.except.option, File: path}
	}
	return []proxy.Program{p}
}

// optionSet is one option the file gives a value.
type optionSet struct{ option, value string }

// proxySaid is what one file says about proxies, or why it was not settled.
type proxySaid struct {
	proxy, except optionSet
	why           string
}

// proxyOptions are the long options that give curl its proxy, the last of them
// winning, with the scheme each one stands for. C_PROXY, C_PROXY1_0 and C_SOCKS4
// to C_SOCKS5_HOSTNAME in src/tool_getparam.c of curl 8.24.0, read 2026-12-24 at
// https://github.com/curl/curl/blob/curl-8_24_0/src/tool_getparam.c
var proxyOptions = map[string]string{
	"proxy": "", "proxy1.0": "", "socks4": "socks4://", "socks4a": "socks4a://", "socks5": "socks5://",
	"socks5-hostname": "socks5h://",
}

// Options this file is known to hold beside a proxy, which take no value and
// take one. Each has been in curl since before version 7.44, except the two
// about revocation, which Windows needs and which are from 7.44 and 7.70.
var (
	plainOptions = words("silent show-error fail location compressed insecure ipv4 ipv6 verbose globoff http1.1 http2 " +
		"proxytunnel proxy-insecure proxy-basic proxy-digest proxy-ntlm proxy-negotiate proxy-anyauth progress-bar " +
		"ssl-no-revoke ssl-revoke-best-effort tlsv1.2 remote-time")
	valuedOptions = words("user-agent header referer cacert capath cert key proxy-user proxy-header proxy-cacert user")
)

// plainLetters are the short options that take no value.
const plainLetters = "sSfLk46vgp#"

func words(list string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(list) {
		set[word] = true
	}
	return set
}

// proxiesIn reads one configuration file for the options about proxies.
func proxiesIn(data []byte) proxySaid {
	var said proxySaid
	// A NUL ends a line and Ctrl-Z may end the file, as insecureLine says.
	settled := len(data) <= configLimit && !bytes.ContainsAny(data, "\x00\x1a")
	for i, raw := range strings.Split(string(data), "\n") {
		line := lineOf(raw)
		if line.blank {
			continue
		}
		name, value, valued := line.option()
		switch {
		case opensMore(name):
			said.why = fmt.Sprintf("line %d of it may lead to another file or start another set of options, which this "+
				"program does not follow", i+1)
			return said
		case !aboutProxies(name):
			settled = settled && (plainOptions[name] && !valued || valuedOptions[name] && valued)
		case !settled || !valued || !said.take(name, value):
			said.why = fmt.Sprintf("line %d of it may name a proxy in a way this program could not settle", i+1)
			return said
		}
	}
	return said
}

// take files one option about proxies, and says whether it could.
func (s *proxySaid) take(name, value string) bool {
	if name == "noproxy" {
		s.except = optionSet{option: name, value: value}
		return true
	}
	scheme, known := proxyOptions[name]
	if value != "" {
		value = scheme + value
	}
	s.proxy = optionSet{option: name, value: value}
	// A SINGLE QUOTE IS PART OF THE VALUE TO curl, which then finds no proxy of
	// that name - the warning is in extract_param.
	return known && !strings.HasPrefix(value, "'")
}

// option is the long name of the option on this line, or the letters of the
// short ones, and the value it is given. An empty value in quotes is a value.
func (l configLine) option() (name, value string, valued bool) {
	value, valued = valueOf(l.rest)
	switch {
	case !l.dashed():
		return l.token, value, valued
	case strings.HasPrefix(l.token, "--"):
		name, given, has := strings.Cut(l.token[2:], "=")
		if has {
			return name, given, true
		}
		return name, value, valued
	case strings.HasPrefix(l.token, "-x"):
		if given := l.token[2:]; given != "" {
			return "proxy", given, true
		}
		return "proxy", value, valued
	case !valued && strings.Trim(l.token[1:], plainLetters) == "":
		return "silent", "", false
	}
	return l.token, value, valued
}

// valueOf is the value after an option: what double quotes hold, with the
// letter after a backslash taken as itself, or everything up to white space -
// extract_param and unslashquote in src/tool_parsecfg.c of curl 8.24.0, read
// 2026-12-24 at https://github.com/curl/curl/blob/curl-8_24_0/src/tool_parsecfg.c
func valueOf(rest string) (string, bool) {
	if !strings.HasPrefix(rest, `"`) {
		if end := strings.IndexFunc(rest, isSpace); end >= 0 {
			rest = rest[:end]
		}
		return rest, rest != ""
	}
	var b strings.Builder
	for i := 1; i < len(rest) && rest[i] != '"'; i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
			if at := strings.IndexByte("tnrv", rest[i]); at >= 0 {
				b.WriteByte("\t\n\r\v"[at])
				continue
			}
		}
		b.WriteByte(rest[i])
	}
	return b.String(), true
}

// aboutProxies says an option could give curl a proxy or its exceptions,
// whatever this program makes of it: one of the names above, one curl 7 took cut
// short, one filled from a variable, or a run of short options with an x in it.
func aboutProxies(name string) bool {
	if strings.HasPrefix(name, "-") {
		return strings.Contains(name, "x")
	}
	name = strings.TrimPrefix(name, "expand-")
	_, gives := proxyOptions[name]
	return gives || len(name) > 2 && (strings.HasPrefix("noproxy", name) || strings.HasPrefix("preproxy", name))
}

// opensMore says an option reads another file or starts another set of options.
func opensMore(name string) bool {
	if strings.HasPrefix(name, "-") {
		return strings.ContainsAny(name, "K:")
	}
	name = strings.TrimPrefix(name, "expand-")
	return name != "" && (strings.HasPrefix("config", name) || strings.HasPrefix("next", name))
}
