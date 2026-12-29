package proxy

import (
	"regexp"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The names of the variables the commands set.
const (
	httpsVariable     = "HTTPS_PROXY"
	nodeSwitch        = "NODE_USE_ENV_PROXY"
	javaOptions       = "JAVA_TOOL_OPTIONS"
	javaFollowsSystem = "-Djava.net.useSystemProxies=true"
)

// nodeSince is from which releases the switch does anything -
// https://nodejs.org/api/cli.html#node_use_env_proxy1, read 2026-12-24.
const nodeSince = "Node.js knows this switch from 22.21 and from 24.5"

// Why a program that goes past a proxy gets no command.
const (
	onlyHTTPS = "no command is offered: certdoctor writes these only for an address that begins with https://"
	withLogin = "no command is offered: the proxy is set here with a user name and a password, and certdoctor does not " +
		"put those in a command"
	notPlainHTTP = "no command is offered: the proxy is not a plain HTTP one, and what this program makes of it was not " +
		"measured"
	unwritableProxy = "no command is offered: the address of the proxy or of the server holds something certdoctor does " +
		"not write into a command"
)

// repair adds the command that sends a program through the proxy it goes past,
// or the sentence that says why there is none.
//
// WHAT EVERY COMMAND SETS WAS MEASURED - probe S51, 2026-12-24, on Windows Server
// 2025: the program went past the proxy, the setting was made the way the
// command makes it, and the next request reached the proxy.
func (s surroundings) repair(p Program, row report.ProgramRoute) report.ProgramRoute {
	if row.GoesPast == nil {
		return row
	}
	at, why := s.plainProxy(row.GoesPast.Server)
	if why == "" {
		row.Fix, why = s.commandFor(p, *row.GoesPast, at)
	}
	if why != "" {
		row.Caveats = append(row.Caveats, why)
	}
	return row
}

// whyNotSentTo is why no program is to be sent to a proxy that gave this answer,
// and empty for one that let the question through.
func whyNotSentTo(answer ChallengeAnswer) string {
	switch {
	case answer.Asked && answer.Status == proxyAuthRequired:
		return "no command is offered: this proxy asks for credentials, so the address of the proxy alone would not get " +
			"this program through it, and certdoctor does not write credentials into a command"
	case answer.Unreached == UnreachedRefused || answer.Unreached == UnreachedSilent:
		return "no command is offered: this run could not reach the proxy itself, and a program sent to it would not " +
			"either"
	}
	return ""
}

// withoutCommandsFor takes back the commands that would send a program to a
// proxy that does not let it through. why holds the reason by the address asked.
//
// IT COMES AFTER THE ROWS ARE WRITTEN because the proxies are asked last, and a
// command somebody can copy must not be one this run has just seen fail.
func withoutCommandsFor(why map[string]string, findings []report.Finding) []report.Finding {
	out := slices.Clone(findings)
	for i := range out {
		row := out[i].ProgramRoute
		if row == nil || row.GoesPast == nil || row.Fix == nil {
			continue
		}
		address, _ := dialableAddress(row.GoesPast.Server.Address, row.GoesPast.Server.Scheme)
		if reason := why[address]; reason != "" {
			changed := *row
			changed.Fix, changed.Caveats = nil, append(slices.Clone(row.Caveats), reason)
			out[i].ProgramRoute = &changed
		}
	}
	return out
}

// nameAndPort are the letters a command is written with: a name or an IPv4
// address, and nothing a shell reads as anything but itself.
var nameAndPort = regexp.MustCompile(`^([A-Za-z0-9._-]+):([0-9]{1,5})$`)

// plainProxy is the proxy as a command names it, or why no command does.
func (s surroundings) plainProxy(server report.ProxyServer) (proxyAt, string) {
	address, _ := dialableAddress(server.Address, server.Scheme)
	parts := nameAndPort.FindStringSubmatch(address)
	switch {
	case lower(s.target.Scheme) != "https":
		return proxyAt{}, onlyHTTPS
	case server.CarriedCredentials:
		return proxyAt{}, withLogin
	case server.Scheme != "" && server.Scheme != "http":
		return proxyAt{}, notPlainHTTP
	case parts == nil || strings.HasPrefix(address, "-"):
		return proxyAt{}, unwritableProxy
	}
	return proxyAt{host: parts[1], port: parts[2]}, ""
}

// proxyAt is a proxy whose parts are safe to write in a command.
type proxyAt struct{ host, port string }

func (a proxyAt) url() string { return "http://" + a.host + ":" + a.port }

// ownCommands are the commands of the programs that keep a proxy of their own,
// by habit, with what the setting reaches.
var ownCommands = map[Habit]struct{ command, reach string }{
	HabitNpm: {"npm config set https-proxy ", "npm keeps it in the .npmrc file of this account and uses it for every " +
		"https:// address that neither NO_PROXY nor its own noproxy setting lists"},
	HabitPnpm: {"pnpm config set https-proxy ", "pnpm keeps it in its settings for this account and uses it for every " +
		"https:// address that neither NO_PROXY nor its own noproxy setting lists"},
	HabitYarnClassic: {"yarn config set https-proxy ", "yarn keeps it in the .yarnrc file of this account and uses it for " +
		"every https:// address, the ones NO_PROXY lists as well"},
	HabitYarnModern: {"yarn config set --home httpsProxy ", "yarn keeps it in the .yarnrc.yml file of this account and uses " +
		"it for every https:// address, the ones NO_PROXY lists as well"},
}

// commandFor picks the command for one program.
func (s surroundings) commandFor(p Program, past report.PassedProxy, at proxyAt) (*report.Fix, string) {
	if own, has := ownCommands[p.Habit]; has {
		return ready(own.command+at.url(), own.reach), ""
	}
	switch p.Habit {
	case HabitGit:
		return s.gitCommand(at)
	case HabitNode:
		return s.nodeCommand(past)
	case HabitJava:
		return s.javaCommand(past, at)
	case HabitWindowsPowerShell:
		return nil, "no command is offered: Windows PowerShell reads only the proxy settings of this account, which are " +
			"in Settings, Network and internet, Proxy"
	default:
		// The rest read HTTPS_PROXY, and two of them have a setting of their own.
	}
	switch p.Name {
	case report.RuntimePip:
		return ready("pip config set global.proxy "+at.url(), "pip keeps it in its settings for this account and uses it "+
			"for every address, the ones NO_PROXY lists as well"), ""
	case report.RuntimeConda:
		return ready("conda config --set proxy_servers.https "+at.url(), "conda keeps it in the .condarc file of this "+
			"account and uses it for every https:// address, the ones NO_PROXY lists as well"), ""
	}
	return s.setting(httpsVariable, at.url(), "every program that reads HTTPS_PROXY uses it afterwards for each https:// "+
		"address NO_PROXY does not list, so put internal addresses in NO_PROXY as well"+s.pythonToo()), ""
}

// pythonToo is what setting a variable takes away from Python programs, and it
// is said only where there are settings to take away.
func (s surroundings) pythonToo() string {
	if s.installed.OS != "windows" {
		return ""
	}
	return " - Python programs stop reading the proxy settings of Windows, their exceptions among them, once such a " +
		"variable is set"
}

// gitCommand names a proxy for this one server, which is the narrowest thing
// git can be told.
func (s surroundings) gitCommand(at proxyAt) (*report.Fix, string) {
	t := s.target.normalise()
	host, port := t.Host, defaultProxyPorts["https"]
	if t.Port != "" && t.Port != port {
		host, port = host+":"+t.Port, t.Port
	}
	if !nameAndPort.MatchString(t.Host + ":" + port) {
		return nil, unwritableProxy
	}
	setting := "http.https://" + host + ".proxy"
	return ready("git config --global "+setting+" "+at.url(), "git uses it only for addresses that begin with https://"+
		host+" - git config --global --unset with the same setting takes it back"), ""
}

// nodeCommand turns on the reading of a variable that is already set.
func (s surroundings) nodeCommand(past report.PassedProxy) (*report.Fix, string) {
	if strings.EqualFold(past.Variable, httpsVariable) {
		return s.setting(nodeSwitch, "1", nodeSince+", and an older one keeps going past the proxy"), ""
	}
	return nil, "no single command does it: Node.js takes a proxy from " + httpsVariable + " and only with " + nodeSwitch +
		" set to 1, so both have to be set - " + nodeSince
}

// javaCommand hands an option to every Java program started afterwards.
//
// IT IS NOT WRITTEN OVER OPTIONS THAT ARE ALREADY THERE: the variable holds them
// all, and setting it would drop somebody's others.
func (s surroundings) javaCommand(past report.PassedProxy, at proxyAt) (*report.Fix, string) {
	// byHand NAMES NO PROXY, because a caveat is a sentence no masking reads.
	options, byHand := "-Dhttps.proxyHost="+at.host+" -Dhttps.proxyPort="+at.port,
		"-Dhttps.proxyHost= and -Dhttps.proxyPort= with the name and the port of this proxy"
	reach := "every Java program started afterwards uses the proxy for each https:// address its http.nonProxyHosts " +
		"setting does not list"
	if s.installed.OS == "windows" && past.NamedBy != report.DecidedByEnvironment {
		options, byHand = javaFollowsSystem, javaFollowsSystem
		reach = "every Java program started afterwards follows the proxy settings of this account"
	}
	if held, _ := s.installed.variable(javaOptions); held != "" {
		return nil, "no command is offered: " + javaOptions + " is already set, and setting it again would drop what it " +
			"holds - add " + byHand + " to it"
	}
	return s.setting(javaOptions, options, reach+", and prints a line that begins with Picked up "+javaOptions), ""
}

// setting is the command that sets one variable, on this platform. The value is
// one this file wrote or nameAndPort let through, so quotes are for a space in
// it and never for a sign a shell would read.
func (s surroundings) setting(variable, value, reach string) *report.Fix {
	if strings.Contains(value, " ") {
		value = `"` + value + `"`
	}
	if s.installed.OS == "windows" {
		return ready(report.SetForAccount+variable+" "+value, reach+". setx keeps it for this account, and only programs "+
			"started afterwards see it, so open a new terminal")
	}
	return ready(report.SetForShell+variable+"="+value, reach+". export reaches this shell and what it starts from now "+
		"on, so the line belongs in the shell's profile to stay")
}

// ready is a command with nothing left to fill in.
func ready(command, caveat string) *report.Fix {
	return &report.Fix{Command: command, Placeholders: []string{}, Caveat: caveat}
}
