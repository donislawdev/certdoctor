package proxy

import (
	"errors"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/pac"
)

// exceptions says whether a list takes the target out of the proxy, the way one
// program reads that list. The error says why it could not be told.
//
// THE READINGS OF THIS FILE ARE NOT RULES OF THE noproxy TOOL. That list is a
// public contract of its own (ADR147), and a reading joins it by the owner's
// decision; these serve the rows about programs.
type exceptions func(list string, t Target) (bool, error)

// The two things that keep a list from being read here.
var (
	errReleasesDiffer = errors.New("releases of this program read it differently for this address")
	errPattern        = errors.New("it holds a pattern this program does not follow")
)

// byRules reads a list by the readings of a program's releases, and answers
// only when all of them agree: which release this is was not established.
func byRules(rules ...Rule) exceptions {
	return func(list string, t Target) (bool, error) {
		first := false
		for i, rule := range rules {
			excused, err := Bypasses(rule, list, t)
			if err != nil {
				return false, err
			}
			if i > 0 && excused != first {
				return false, errReleasesDiffer
			}
			first = excused
		}
		return first, nil
	}
}

// lastLabels is NO_PROXY as npm and pnpm read it: an entry matches a host whose
// last labels are the entry's. There is no wildcard, no port and no network.
//
// SOURCE: isNoProxy in lib/proxy.js of @npmcli/agent, from npm 11.21.3, and in
// dist/pnpm.mjs of pnpm 11.29.1, both read 2026-12-24 from the packages.
func lastLabels(list string, t Target) (bool, error) {
	host := labelsOf(lower(unwrap(t.Host)))
	return slices.ContainsFunc(strings.Split(list, ","), func(entry string) bool {
		labels := labelsOf(strings.TrimSpace(entry))
		return len(labels) > 0 && len(labels) <= len(host) && slices.Equal(labels, host[len(host)-len(labels):])
	}), nil
}

// pnpmLabels is the same reading by pnpm, whose releases took it from npm. From
// 12 on pnpm compares the letters in either case, and before it in the case they
// are written in - matches_host in network/src/proxy.rs of 12.30.1, read
// 2026-12-24. A list that depends on it is not settled here.
func pnpmLabels(list string, t Target) (bool, error) {
	asWritten, _ := lastLabels(list, t)
	if folded, _ := lastLabels(lower(list), t); folded != asWritten {
		return false, errReleasesDiffer
	}
	return asWritten, nil
}

func labelsOf(name string) []string {
	return slices.DeleteFunc(strings.Split(name, "."), func(label string) bool { return label == "" })
}

// yarnClassicZones is NO_PROXY as yarn 1 reads it.
//
// ONLY THE FIRST PLACE AN ENTRY APPEARS IN THE HOST COUNTS, so ".a" does not
// match "a.b.a". That is what the code does, and the row has to say what yarn
// will do rather than what it ought to.
//
// SOURCE: uriInNoProxy in lib/cli.js of yarn 1.22.22, read 2026-12-24 from the
// published package.
func yarnClassicZones(list string, t Target) (bool, error) {
	if list == "*" {
		return true, nil
	}
	port := t.Port
	if port == "" {
		port = defaultProxyPorts[lower(t.Scheme)]
	}
	host := dotted(unwrap(t.Host))
	return slices.ContainsFunc(strings.Split(list, ","), func(zone string) bool {
		parts := strings.Split(strings.TrimSpace(zone), ":")
		name := dotted(parts[0])
		if at := strings.Index(host, name); at < 0 || at != len(host)-len(name) {
			return false
		}
		return len(parts) == 1 || parts[1] == port
	}), nil
}

// dotted gives a name exactly one leading dot, in lower case.
func dotted(name string) string { return "." + strings.TrimLeft(lower(name), ".") }

// urllibOverride is the Windows exception list as Python's urllib reads it.
//
// SOURCE: _proxy_bypass_winreg_override in Lib/urllib/request.py of Python 3.14,
// read 2026-12-24 - fnmatch over the whole host. Its "*" and "?" are the ones of
// a PAC file, and a set of letters in square brackets, which the two spell
// differently, is the one form of it this does not follow.
// https://github.com/python/cpython/blob/3.14/Lib/urllib/request.py
func urllibOverride(list string, t Target) (bool, error) {
	host := lower(unwrap(t.Host))
	for _, entry := range strings.Split(list, ";") {
		entry = strings.TrimSpace(entry)
		switch {
		case entry == localMacro:
			if !strings.Contains(host, ".") {
				return true, nil
			}
		case strings.Contains(entry, "["):
			return false, errPattern
		case pac.ShExpMatch(host, lower(entry)):
			return true, nil
		}
	}
	return false, nil
}

// requestsOverride is the same list as requests reads it, with code of its own: a
// pattern has to match only the BEGINNING of the host, so "10." excuses 10.0.0.5
// and "intra" excuses intranet.corp.
//
// SOURCE: proxy_bypass_registry in src/requests/utils.py of requests 2.34.0,
// read 2026-12-24. It builds a regular expression out of the entry and escapes
// the dot alone, so an entry with another sign of one is not followed here.
// https://github.com/psf/requests/blob/v2.34.0/src/requests/utils.py
func requestsOverride(list string, t Target) (bool, error) {
	host := lower(unwrap(t.Host))
	for _, entry := range strings.Split(list, ";") {
		switch {
		case entry == "":
		case entry == localMacro && !strings.Contains(host, "."):
			return true, nil
		case strings.ContainsAny(entry, `[](){}+^$|\`):
			return false, errPattern
		case pac.ShExpMatch(host, lower(entry)+"*"):
			return true, nil
		}
	}
	return false, nil
}

// javaOverride is the same list as Java reads it once java.net.useSystemProxies
// is on: the plain beginning of the host in lower case, with no wildcard at all,
// so "*.corp" excuses nothing there.
//
// SOURCE: getSystemProxies in DefaultProxySelector.c for Windows, OpenJDK 21,
// read 2026-12-24.
// https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/DefaultProxySelector.c
func javaOverride(list string, t Target) (bool, error) {
	host := lower(unwrap(t.Host))
	return slices.ContainsFunc(splitList(list, "; "), func(entry string) bool {
		return strings.HasPrefix(host, entry) || strings.HasPrefix(localMacro, entry) && !strings.Contains(host, ".")
	}), nil
}

// frameworkOverride is the same list as .NET Framework reads it, and Windows
// PowerShell with it: the way Windows describes the list, and this machine
// itself is never asked for through a proxy.
//
// "<local>" ALSO TAKES OUT THE NAMES OF THIS MACHINE'S OWN DOMAIN there, which
// this program does not read (OBS287).
//
// SOURCE: IsBypassedManual in webproxy.cs and BypassStringEscape in
// _WebProxyDataBuilder.cs of .NET Framework, read 2026-12-24.
// https://github.com/microsoft/referencesource/tree/main/System/net/System/Net
func frameworkOverride(list string, t Target) (bool, error) {
	host := lower(unwrap(t.Host))
	if addr, isAddr := asAddr(host); host == "localhost" || isAddr && addr.IsLoopback() {
		return true, nil
	}
	return Bypasses(RuleWinINET, list, t)
}

// dotNetOverride is the same list as .NET reads it: the scheme in front of an
// entry is dropped, a port is compared as part of the host and so never matches,
// and a space ends an entry.
//
// "<local>" ALSO TAKES OUT THE ADDRESSES OF THIS MACHINE, which are not read
// here, so a target given as an address is not answered for beside it.
//
// SOURCE: UpdateConfiguration and GetMultiProxy in HttpWindowsProxy.cs of .NET
// 10, read 2026-12-24.
// https://github.com/dotnet/runtime/tree/v10.0.0/src/libraries/System.Net.Http
func dotNetOverride(list string, t Target) (bool, error) {
	host := lower(unwrap(t.Host))
	local := false
	for _, entry := range strings.Split(list, ";") {
		entry = dotNetEntry(entry)
		if isLocalMacro(entry) {
			local = true
			continue
		}
		if entry != "" && matchStar(host, entry) {
			return true, nil
		}
	}
	if !local {
		return false, nil
	}
	addr, isAddr := asAddr(host)
	if isAddr && !addr.IsLoopback() {
		return false, errPattern
	}
	return isAddr || !strings.Contains(host, "."), nil
}

// dotNetEntry is the part of one entry .NET compares with the host.
func dotNetEntry(entry string) string {
	entry = lower(strings.TrimLeft(entry, " "))
	entry = strings.TrimPrefix(strings.TrimPrefix(entry, "http://"), "https://")
	entry = strings.TrimPrefix(entry, "[")
	if end := strings.IndexAny(entry, " ]"); end >= 0 {
		entry = entry[:end]
	}
	return entry
}
