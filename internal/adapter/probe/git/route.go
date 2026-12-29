package git

import (
	"net/url"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// WHICH PROXY git'S CONFIGURATION NAMES FOR AN ADDRESS - ADR191.
//
// SOURCE, inviolable rule 18: http.c of git 2.54.0, where http.proxy wins over
// every variable and an empty one means no proxy, and urlmatch.c, which picks
// between http.proxy and http.<url>.proxy. Read 2026-12-24 at
// https://github.com/git/git/tree/v2.54.0 . MEASURED the same day by probe S51:
// "git config --global http.https://<host>.proxy" sent git through the proxy.
//
// remote.<name>.proxy IS NOT READ, because it is a setting of one repository and
// this program answers about the machine.

// keyProxy is the key that names git's proxy, lower-cased as git canonicalises it.
const keyProxy = "proxy"

// proxySetting is one http.proxy of the configuration.
type proxySetting struct {
	// scope is the URL its section names, and empty for http.proxy itself.
	scope string
	value string
	// where is the file it stands in, or the variable that carries it, and
	// inFile tells the two apart.
	where  string
	inFile bool
	// condition is the one git reads it under, and empty for none.
	condition string
	// bare says it stands with no value at all, and git stops on that.
	bare bool
}

// Programs is the git a typed command starts, with what its configuration says
// about a proxy for this target, and nothing when there is no git.
func Programs(source file.Source, pathDirs []string, env Environment, target probe.Target) []proxy.Program {
	hits := probe.OnPath(source, pathDirs, "git.exe", "git")
	if len(hits) == 0 {
		return nil
	}
	p := proxy.Program{Name: "git", Path: hits[0].Path, Habit: proxy.HabitGit}
	settings := readSettings(source, systemConfigNear(source, p.Path), env)
	p.Own, p.Unread = proxyFor(settings, target)
	return []proxy.Program{p}
}

// proxyFor is the http.proxy git takes for the target. The text says why it was
// not settled.
func proxyFor(settings Settings, target probe.Target) (*proxy.OwnProxy, string) {
	if settings.Unreadable != "" {
		return nil, settings.Unreadable
	}
	if why := settings.Conditional[""]; why != "" {
		return nil, why
	}
	wanted, err := url.Parse(target.URL)
	if err != nil {
		return nil, "the address could not be compared with the ones git's settings name"
	}
	var won, open *proxySetting
	best, openBest := 0, 0
	for i := range settings.Proxies {
		setting := &settings.Proxies[i]
		length, applies, certain := setting.appliesTo(wanted)
		switch {
		case !applies:
		case !certain || setting.condition != "":
			if open == nil || length >= openBest {
				open, openBest = setting, length
			}
		case won == nil || length >= best:
			// EQUAL IS ENOUGH, because git takes the later of two that match alike.
			won, best = setting, length
		}
	}
	switch {
	case open != nil && (won == nil || openBest >= best):
		return nil, open.unsettled()
	case won == nil:
		return nil, ""
	case won.bare:
		return nil, won.said() + " with no value, and git stops there"
	}
	return won.own(), ""
}

// appliesTo says whether this setting is for the address, how much of its host
// it names - the number git ranks two of them by - and whether that is certain.
//
// A PATH OR A USER NAME LEAVES IT OPEN. The address of this run is a server's
// and git asks for a repository on it, so whether its path or its user name is
// the one in the setting is not known here.
func (s *proxySetting) appliesTo(wanted *url.URL) (length int, applies, certain bool) {
	if s.scope == "" {
		return 0, true, true
	}
	scope, err := url.Parse(s.scope)
	if err != nil {
		// git passes over a URL it cannot read, and the two do not refuse the same
		// ones, so one that mentions the host is left open.
		return len(wanted.Hostname()), strings.Contains(strings.ToLower(s.scope), wanted.Hostname()), false
	}
	if !strings.EqualFold(scope.Scheme, wanted.Scheme) || portOf(scope) != portOf(wanted) ||
		!hostMatches(strings.ToLower(scope.Hostname()), strings.ToLower(wanted.Hostname())) {
		return 0, false, true
	}
	plain := scope.User == nil && scope.RawQuery == "" && strings.Trim(scope.Path, "/") == ""
	return len(scope.Hostname()), true, plain
}

// hostMatches is match_host: label by label, with "*" for exactly one of them.
func hostMatches(pattern, host string) bool {
	want, have := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(want) != len(have) {
		return false
	}
	for i, label := range want {
		if label != "*" && label != have[i] {
			return false
		}
	}
	return true
}

// portOf is the port of a URL with the default one filled in, as url_normalize
// leaves both spellings the same.
func portOf(u *url.URL) string {
	switch port := strings.TrimLeft(u.Port(), "0"); {
	case port != "":
		return port
	case strings.EqualFold(u.Scheme, "https"):
		return "443"
	}
	return "80"
}

func (s *proxySetting) own() *proxy.OwnProxy {
	own := &proxy.OwnProxy{Value: s.value, Setting: s.name()}
	if s.inFile {
		own.File = s.where
	} else {
		own.Setting = s.where
	}
	return own
}

// name is the setting as git prints it. A user name and a password in its URL
// are left out, because this name reaches the report - inviolable rule 17.
func (s *proxySetting) name() string {
	if s.scope == "" {
		return "http.proxy"
	}
	scheme, rest, _ := strings.Cut(s.scope, "://")
	if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return "http.<url>.proxy"
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	return "http." + scheme + "://" + rest + ".proxy"
}

// said is where the setting stands and which one it is.
func (s *proxySetting) said() string { return s.where + " sets " + s.name() }

func (s *proxySetting) unsettled() string {
	if s.condition != "" {
		return s.condition + ", and " + s.said() + " there"
	}
	return s.said() + ", and whether that is for the address git asks for is not known here"
}
