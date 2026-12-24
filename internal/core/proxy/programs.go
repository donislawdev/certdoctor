package proxy

import "strings"

// Installed is what the entry point found out about the programs on PATH.
type Installed struct {
	// OS is the platform's name, "windows" and "darwin" among them.
	OS string
	// Lookup reads one variable the way a program of this platform does, and
	// Names lists every variable set. Python looks through all the names.
	Lookup Lookup
	Names  []string
	// Programs are in report order, one for each program a typed command starts.
	Programs []Program
}

// Programs finds the programs on PATH and reads what their own settings say
// about proxies for this run's target. It starts none of them.
type Programs func() Installed

// Program is one program a typed command starts, and what its own settings say.
type Program struct {
	// Name is the name the trust matrix gives it.
	Name string
	// Path is the file on PATH a typed command starts.
	Path string
	// Habit is how it looks for a proxy.
	Habit Habit
	// Unread is why its own settings could not be told, and empty when they were.
	Unread string
	// Own is what its own settings say about this target's proxy, and nil when
	// they say nothing.
	Own *OwnProxy
	// Exceptions is the list in its own settings, and nil when it has none.
	Exceptions *OwnExceptions
	// Follows says the program was switched to a place it does not read by
	// itself: node to the variables, java to the settings of this account.
	Follows bool
}

// OwnProxy is one setting of a program that names a proxy, or that names none on
// purpose.
type OwnProxy struct {
	// Value is the proxy as the setting holds it, and empty when the setting
	// says to use none.
	Value string
	// Setting is its name, and File the file it is in - empty for a variable.
	Setting, File string
}

// OwnExceptions is the exception list in a program's own settings.
type OwnExceptions struct {
	List          string
	Setting, File string
}

// Habit is how a program looks for a proxy: which variables it reads, whether
// it reads the settings of this account, and what turns that off.
//
// MEASURED AND NOT ASSUMED: probe S51 ran every program below on Windows Server
// 2025 against a proxy that records what reaches it, 265 runs on 2026-12-24,
// and the versions are in internal_tools/README.md. What only the source
// settles is cited beside the entry of habits.
type Habit uint8

const (
	// HabitUnknown is a program nobody gave a habit, and its row says so.
	HabitUnknown Habit = iota
	// HabitGit and the ones below it are named after the program that has it.
	HabitGit
	HabitCurl
	HabitNode
	HabitNpm
	HabitPnpm
	HabitYarnClassic
	HabitYarnModern
	// HabitPython is urllib in Python, and botocore in the AWS CLI.
	HabitPython
	// HabitRequests is requests: pip, the Azure CLI, gcloud and Conda.
	HabitRequests
	HabitJava
	// HabitPowerShell is PowerShell 7 on .NET, and HabitWindowsPowerShell the
	// one that comes with Windows.
	HabitPowerShell
	HabitWindowsPowerShell
)

// systemUse is what a program takes from the proxy settings of this account.
type systemUse uint8

const (
	systemIgnored systemUse = iota
	// systemServers - the proxy named there, and never the script.
	systemServers
	// systemScripts - the script those settings lead to, and then the proxy.
	systemScripts
)

// emptyValue is what a program makes of a proxy variable set to nothing.
type emptyValue uint8

const (
	emptyPassedOver emptyValue = iota
	// emptyHides - an empty lower case name hides the upper case one.
	emptyHides
	// emptyDecides - it means no proxy, and nothing after it is asked.
	emptyDecides
)

// habit is one program's rules, as data.
type habit struct {
	// https and http are the variables that can name a proxy for an address of
	// that scheme, without their _proxy ending, the first that does winning.
	https, http []string
	// lowerHTTP says http_proxy is read in lower case alone, and upperFirst
	// that the upper case name wins over the lower case one.
	lowerHTTP, upperFirst bool
	empty                 emptyValue
	// excuses reads the exception list in NO_PROXY and in the own settings, and
	// is nil for a program that reads neither.
	excuses exceptions
	// ownIgnoresNoProxy says a proxy in the program's own settings is used for
	// an address NO_PROXY lists as well.
	ownIgnoresNoProxy bool
	system            systemUse
	// systemExcuses reads the exception list of Windows.
	systemExcuses exceptions
	// switchesOff says whether a variable that is set keeps the program from
	// reading the settings of this account.
	switchesOff func(name string) bool
	// needsSwitch says it reads the places above only when told to - Follows.
	needsSwitch bool
}

// habits is the table. The sources, each read 2026-12-24:
//
// git - get_curl_handle in http.c of v2.54.0: a variable set to nothing means
// no proxy, http_proxy counts in lower case alone, and NO_PROXY is handed to
// libcurl for a proxy in http.proxy too.
// https://github.com/git/git/blob/v2.54.0/http.c
//
// npm - lib/proxy.js of @npmcli/agent in npm 11.21.3, and yarn 1 -
// getProxyFromURI in lib/cli.js of 1.22.22, both from the published packages.
//
// pnpm - createPackageManagerNetworkConfig in dist/pnpm.mjs of 11.29.1, and the
// same settings in dist/pnpm.cjs of 10.34.10, from the published packages.
//
// Python - getproxies in Lib/urllib/request.py of 3.14: any variable whose name
// ends in _proxy turns the registry off, NO_PROXY among them.
// https://github.com/python/cpython/blob/3.14/Lib/urllib/request.py
//
// requests - select_proxy and get_environ_proxies in src/requests/utils.py of
// 2.34.0. https://github.com/psf/requests/blob/v2.34.0/src/requests/utils.py
//
// The AWS CLI - ProxyConfiguration in botocore/httpsession.py, which asks for
// the scheme and never for "all".
// https://github.com/boto/botocore/blob/develop/botocore/httpsession.py
//
// Java - select in DefaultProxySelector.java of OpenJDK 21: https.proxyHost or
// http.proxyHost, then proxyHost, then socksProxyHost, and only without any of
// them the settings of the system, when java.net.useSystemProxies is on.
// https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/classes/sun/net/spi/DefaultProxySelector.java
//
// PowerShell 7 - HttpEnvironmentProxy and HttpWindowsProxy of .NET 10: a
// variable naming a proxy turns the Windows settings off, NO_PROXY alone does
// not. https://github.com/dotnet/runtime/tree/v10.0.0/src/libraries/System.Net.Http
var habits = map[Habit]habit{
	HabitGit: {https: []string{"https", allProxyToken}, http: []string{"http", allProxyToken}, lowerHTTP: true,
		empty: emptyDecides, excuses: byRules(RuleNoProxyCurl)},
	HabitCurl: {https: []string{"https", allProxyToken}, http: []string{"http", allProxyToken}, lowerHTTP: true,
		empty: emptyPassedOver, excuses: byRules(RuleNoProxyCurl, RuleNoProxyCurlZeroBits)},
	HabitNode: {https: []string{"https"}, http: []string{"http"}, needsSwitch: true, excuses: byRules(
		RuleNoProxyNodeHTTP, RuleNoProxyNodeHTTPDotBoundary, RuleNoProxyNodeFetch, RuleNoProxyNodeFetchApex,
		RuleNoProxyNodeFetchBareIPv6, RuleNoProxyNodeFetchTrailingDot, RuleNoProxyNodeFetchWildcard)},
	HabitNpm:  {https: []string{"https"}, http: []string{"https", "http", ""}, excuses: lastLabels},
	HabitPnpm: {https: []string{"https"}, http: []string{"https", "http", ""}, excuses: pnpmLabels},
	HabitYarnClassic: {https: []string{"https", "http"}, http: []string{"http"}, upperFirst: true,
		excuses: yarnClassicZones, ownIgnoresNoProxy: true},
	HabitYarnModern: {},
	HabitPython: {https: []string{"https"}, http: []string{"http"}, empty: emptyHides,
		excuses: byRules(RuleNoProxyPython), system: systemServers, systemExcuses: urllibOverride, switchesOff: endsInProxy},
	HabitRequests: {https: []string{"https", allProxyToken}, http: []string{"http", allProxyToken}, empty: emptyHides,
		excuses: byRules(RuleNoProxyRequests, RuleNoProxyRequestsDotBoundary), ownIgnoresNoProxy: true,
		system: systemServers, systemExcuses: requestsOverride, switchesOff: endsInProxy},
	HabitJava: {excuses: byRules(RuleNonProxyHosts), ownIgnoresNoProxy: true, needsSwitch: true,
		system: systemScripts, systemExcuses: javaOverride},
	HabitPowerShell: {https: []string{"https", allProxyToken}, http: []string{"http", allProxyToken},
		excuses: byRules(RuleNoProxyDotNet, RuleNoProxyDotNetNetworks), system: systemScripts,
		systemExcuses: dotNetOverride, switchesOff: namesAProxy},
	HabitWindowsPowerShell: {system: systemScripts, systemExcuses: frameworkOverride},
}

// tokens are the variables the program reads for an address of one scheme.
func (h habit) tokens(scheme string) []string {
	if lower(scheme) == "https" {
		return h.https
	}
	return h.http
}

// spellings are the names of one variable in the order the program tries them.
// An empty token is the variable called just "proxy", which npm and pnpm read.
func (h habit) spellings(token string) []string {
	name := strings.TrimPrefix(token+environmentSuffix, "_")
	switch {
	case token == "http" && h.lowerHTTP:
		return []string{name}
	case h.upperFirst:
		return []string{strings.ToUpper(name), name}
	}
	return []string{name, strings.ToUpper(name)}
}

// endsInProxy is what turns the settings of this account off for Python: any
// variable whose name ends in _proxy, NODE_USE_ENV_PROXY and PIP_PROXY among
// them.
func endsInProxy(name string) bool {
	return len(name) > len(environmentSuffix) && strings.HasSuffix(lower(name), environmentSuffix)
}

// namesAProxy is what turns them off for .NET.
func namesAProxy(name string) bool {
	switch lower(name) {
	case "http_proxy", "https_proxy", "all_proxy":
		return true
	}
	return false
}
