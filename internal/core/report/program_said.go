package report

import (
	"slices"
	"strings"
)

// noProxy is the one variable that lists addresses. Any other that sends a
// program straight to the server does it by being empty.
const noProxy = "NO_PROXY"

// ProgramRouteSaid is the sentence of one answer about proxies, for every
// program that gave it.
//
// IT TAKES A LIST BECAUSE THE PAGES FOR PEOPLE JOIN THE ROWS THAT SAY THE SAME.
// A machine with twelve programs and no proxy would otherwise print one fact
// twelve times. A row on its own is the same sentence with one name in it, so a
// joined line and a row cannot come to say different things.
//
// NO ADDRESS IS IN IT, for the masking rule every summary of the proxy layer
// follows: a bare "host:port" is not recognised in running text. The address
// stands beside the sentence, where it is masked as what it is.
func ProgramRouteSaid(programs []string, r ProgramRoute) string {
	who := joined(programs)
	one := len(programs) == 1
	if r.Route == RouteUndetermined {
		return "which way " + who + verb(one, " goes", " go") + " was not established: " + r.Detail
	}
	if r.Route == RouteProxy {
		return who + verb(one, " goes", " go") + " through " + r.throughWhat(one)
	}
	return who + verb(one, " goes", " go") + " straight to the server: " + r.whyDirect(one)
}

// throughWhat names the proxy by the place that chose it.
func (r ProgramRoute) throughWhat(one bool) string {
	switch r.DecidedBy {
	case DecidedByOwnSettings:
		return "the proxy in " + verb(one, "its", "their") + " own settings (" + r.settingSaid() + ")"
	case DecidedByEnvironment:
		return "the proxy " + r.Setting + " names"
	case DecidedByScript:
		return "the proxy the automatic configuration script picks for this address"
	default:
		return "the proxy in this account's proxy settings"
	}
}

// whyDirect says why a program asks no proxy, and what it leaves unused.
func (r ProgramRoute) whyDirect(one bool) string {
	switch r.DecidedBy {
	case DecidedByOwnSettings:
		return verb(one, "its", "their") + " own settings leave this address out of the proxy (" + r.settingSaid() + ")"
	case DecidedByScript:
		return "the automatic configuration script sends this address past every proxy"
	case DecidedBySystemSettings:
		return "this account's proxy settings leave this address out of the proxy"
	case DecidedByEnvironment:
		if r.GoesPast == nil && !strings.EqualFold(r.Setting, noProxy) {
			return r.Setting + " is set to nothing, which " + verb(one, "it takes", "they take") + " as no proxy"
		}
		if r.GoesPast == nil {
			return r.Setting + " leaves this address out of the proxy"
		}
		return "with " + r.Setting + " set " + verb(one, "it does", "they do") + " not read " + r.GoesPast.placeSaid()
	default:
		// No place decided, which the two sentences below are about.
	}
	if r.GoesPast == nil {
		return "no place " + verb(one, "it reads", "they read") + " names a proxy for this address"
	}
	return verb(one, "it does", "they do") + " not read " + r.GoesPast.placeSaid()
}

// placeSaid is the place that names the proxy gone past.
func (p PassedProxy) placeSaid() string {
	switch p.NamedBy {
	case DecidedByScript:
		return "the automatic configuration script this account's settings lead to, which picks a proxy for this address"
	case DecidedByEnvironment:
		return p.Variable + ", which names a proxy for this address"
	default:
		return "this account's proxy settings, which name a proxy for this address"
	}
}

// settingSaid is the setting and the file a person opens to change it.
func (r ProgramRoute) settingSaid() string {
	if r.SettingFile == "" {
		return r.Setting
	}
	return r.Setting + " in " + r.SettingFile
}

// SaysTheSameRoute reports whether two rows differ in nothing but the program
// and its file, so a page for people can print them as one line.
//
// THE COMMAND COUNTS AS PART OF WHAT A ROW SAYS. Programs that read one variable
// carry the same command, and it is one thing to run for all of them. A command
// of one program keeps its row apart, because no other row holds it.
func SaysTheSameRoute(a, b ProgramRoute) bool {
	return a.Route == b.Route && a.DecidedBy == b.DecidedBy && a.Setting == b.Setting &&
		a.SettingFile == b.SettingFile && a.Detail == b.Detail &&
		sameServer(a.Proxy, b.Proxy) && samePast(a.GoesPast, b.GoesPast) &&
		slices.Equal(a.Caveats, b.Caveats) && sameFix(a.Fix, b.Fix)
}

// sameFix compares what a person sees of two commands.
func sameFix(a, b *Fix) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Command == b.Command && a.Caveat == b.Caveat && a.Elevation == b.Elevation &&
		slices.Equal(a.Placeholders, b.Placeholders)
}

func sameServer(a, b *ProxyServer) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func samePast(a, b *PassedProxy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// joined lists names the way a sentence does: "git", "git and curl", "git, curl
// and npm".
func joined(names []string) string {
	last := len(names) - 1
	if last < 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

func verb(one bool, singular, plural string) string {
	if one {
		return singular
	}
	return plural
}
