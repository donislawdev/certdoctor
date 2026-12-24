package proxy

import (
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// surroundings is what a route is worked out from: the programs, the target and
// what the rest of this layer has read of the machine.
type surroundings struct {
	installed Installed
	target    Target
	lenses    []Lens
	scripts   []script
	discovery Discovery
}

// answer is one place's word about the target: a proxy, none on purpose, or a
// reason it could not be told. A nil one says the place had nothing to say.
type answer struct {
	by            report.RouteDecider
	setting, file string
	// server is the proxy, and nil when the place says to use none.
	server *report.ProxyServer
	// why is set when the answer could not be told, and nothing else counts then.
	why string
}

func untold(why string) *answer { return &answer{why: why} }

// notReadHere is why a program without rules of its own has no route.
const notReadHere = "how this program looks for a proxy is not known here, which is a gap in certdoctor"

// routeOf is the row of one program, without the command it may carry.
//
// THE PLACES ARE ASKED IN THE ORDER THE PROGRAMS ASK THEM, and it is one order
// for all of them - own settings, variables, the account's settings - measured
// by probe S51. What differs is which places a program has, and that is the
// table of habits.
func (s surroundings) routeOf(p Program) report.ProgramRoute {
	row := report.ProgramRoute{Program: p.Name, Path: p.Path}
	h, known := habits[p.Habit]
	if !known {
		return undetermined(row, notReadHere)
	}
	if p.Unread != "" {
		return undetermined(row, p.Unread)
	}
	found := s.ownAnswer(p, h)
	if found == nil {
		found = s.environmentAnswer(p, h)
	}
	off := s.switchedOff(h)
	if found == nil && off == "" {
		found = s.accountAnswer(p, h)
	}
	if found == nil {
		found = s.excusedAnswer(p, h)
	}
	switch {
	case found == nil:
		return s.unnamed(row, h, off)
	case found.why != "":
		return undetermined(row, found.why)
	}
	row.DecidedBy, row.Setting, row.SettingFile = found.by, found.setting, found.file
	row.Route, row.Proxy = report.RouteDirect, found.server
	if found.server != nil {
		row.Route = report.RouteProxy
	}
	if p.Habit == HabitNode && found.server != nil {
		row.Caveats = []string{"it does so because of " + nodeSwitch + " or --use-env-proxy. " + nodeSince +
			", and which release this one is was not asked"}
	}
	return row
}

func undetermined(row report.ProgramRoute, why string) report.ProgramRoute {
	row.Route, row.Detail = report.RouteUndetermined, why
	return row
}

// unnamed is the row of a program none of whose places names a proxy or leaves
// this address out of one. It connects to the server itself, and the question
// left is which proxy of this machine it goes past.
//
// off is the variable that keeps it from reading the account's settings. It is
// what decided only when those settings name a proxy - otherwise the program
// would have gone the same way without it.
func (s surroundings) unnamed(row report.ProgramRoute, h habit, off string) report.ProgramRoute {
	row.Route, row.DecidedBy = report.RouteDirect, report.DecidedByNothing
	if off != "" {
		if row.GoesPast = s.accountsProxy(h.system); row.GoesPast != nil {
			row.DecidedBy, row.Setting = report.DecidedByEnvironment, off
			return row
		}
	}
	row.GoesPast = s.namedHere()
	return row
}

// ownAnswer is what the program's own settings say.
func (s surroundings) ownAnswer(p Program, h habit) *answer {
	if p.Own == nil {
		return nil
	}
	own := &answer{by: report.DecidedByOwnSettings, setting: p.Own.Setting, file: p.Own.File}
	if p.Own.Value == "" {
		return own
	}
	server, ok := parseServer(p.Own.Value)
	if !ok {
		return untold(p.Own.Setting + inFile(p.Own.File) + " names no proxy in a form this program reads")
	}
	if p.Exceptions != nil || !h.ownIgnoresNoProxy {
		if excused := s.excusedAnswer(p, h); excused != nil {
			return excused
		}
	}
	own.server = reported(server)
	return own
}

// environmentAnswer is what the variables this program reads say.
func (s surroundings) environmentAnswer(p Program, h habit) *answer {
	if h.needsSwitch && !p.Follows {
		return nil
	}
	name, value := s.variableFor(h)
	if name == "" {
		return nil
	}
	if value == "" {
		return &answer{by: report.DecidedByEnvironment, setting: name}
	}
	server, ok := parseServer(value)
	if !ok {
		return untold(name + " names no proxy in a form this program reads")
	}
	if excused := s.excusedAnswer(p, h); excused != nil {
		return excused
	}
	return &answer{by: report.DecidedByEnvironment, setting: name, server: reported(server)}
}

// variableFor is the variable a program takes its proxy for this target from,
// and an empty name when none that it reads is set. An empty value beside a
// name says the program takes that as "no proxy".
func (s surroundings) variableFor(h habit) (name, value string) {
	for _, token := range h.tokens(s.target.Scheme) {
		for _, spelling := range h.spellings(token) {
			held, set := s.installed.variable(spelling)
			switch {
			case held != "":
				return s.installed.spelled(spelling), held
			case set && h.empty == emptyDecides:
				return s.installed.spelled(spelling), ""
			}
			if set && h.empty == emptyHides {
				break
			}
		}
	}
	return "", ""
}

// excusedAnswer is the program's exception list, when it leaves this target out
// of the proxy or could not be read. The one in its own settings stands in for
// NO_PROXY rather than beside it.
func (s surroundings) excusedAnswer(p Program, h habit) *answer {
	list, found := "", &answer{by: report.DecidedByEnvironment}
	switch {
	case h.excuses == nil:
		return nil
	case p.Exceptions != nil:
		list = p.Exceptions.List
		found.by, found.setting, found.file = report.DecidedByOwnSettings, p.Exceptions.Setting, p.Exceptions.File
	case h.needsSwitch && !p.Follows, len(h.tokens(s.target.Scheme)) == 0:
		return nil
	default:
		if list, found.setting = s.noProxy(h); list == "" {
			return nil
		}
	}
	excused, err := h.excuses(list, s.target)
	switch {
	case err != nil:
		return untold("whether " + found.setting + inFile(found.file) + " leaves this address out of the proxy could not " +
			"be told: " + err.Error())
	case excused:
		return found
	}
	return nil
}

// noProxy is the list in NO_PROXY and the name it was read under.
func (s surroundings) noProxy(h habit) (list, name string) {
	for _, spelling := range h.spellings(noProxyToken) {
		if held, _ := s.installed.variable(spelling); held != "" {
			return held, s.installed.spelled(spelling)
		}
	}
	return "", ""
}

// switchedOff is the variable that keeps a program from reading the account's
// settings, and empty when none does. The one named is the first by name, so
// two runs name the same one.
func (s surroundings) switchedOff(h habit) string {
	if h.system == systemIgnored || h.switchesOff == nil {
		return ""
	}
	first := ""
	for _, name := range s.installed.Names {
		if held, _ := s.installed.variable(name); held == "" || !h.switchesOff(name) {
			continue
		}
		if first == "" || name < first {
			first = name
		}
	}
	return first
}

// accountAnswer is what the proxy settings of this account say to this program.
func (s surroundings) accountAnswer(p Program, h habit) *answer {
	if h.system == systemIgnored || h.needsSwitch && !p.Follows {
		return nil
	}
	account, there := s.account()
	switch {
	case !there:
		return nil
	case !account.Read:
		return untold("this program follows the proxy settings of this account, and they could not be read: " + account.Detail)
	}
	if h.system == systemScripts {
		if found := s.scriptAnswer(account); found != nil {
			return found
		}
	}
	return s.serverAnswer(account, h)
}

// serverAnswer is the proxy the account's settings name directly.
func (s surroundings) serverAnswer(account Lens, h habit) *answer {
	server, ok := ServerFor(account.Servers, s.target.Scheme)
	if !ok {
		if slices.ContainsFunc(account.Servers, func(other Server) bool { return strings.HasPrefix(other.Protocol, "socks") }) {
			return untold("the proxy settings of this account name only a SOCKS proxy for this address, and what this " +
				"program makes of one was not measured")
		}
		return nil
	}
	reads := h.systemExcuses
	if account.Rule == RuleExceptionsList {
		reads = byRules(RuleExceptionsList)
	}
	excused, err := reads(account.Bypass, s.target)
	switch {
	case err != nil:
		return untold("whether the exception list in this account's proxy settings leaves this address out could not be " +
			"told: " + err.Error())
	case excused:
		return &answer{by: report.DecidedBySystemSettings}
	}
	return &answer{by: report.DecidedBySystemSettings, server: reported(server)}
}

// scriptAnswer is what the script the account's settings lead to says, and nil
// when they lead to none.
//
// ONLY A SCRIPT THESE SETTINGS LEAD TO COUNTS. One given on the command line is
// a question of the person running this, and no program on the machine reads it.
func (s surroundings) scriptAnswer(account Lens) *answer {
	one, why := s.accountScript(account)
	switch {
	case why != "":
		return untold(why)
	case one == nil:
		return nil
	case !one.settled():
		return untold("the proxy settings of this account lead to an automatic configuration script this run did not " +
			"settle, and the row of that script says why")
	}
	chosen, _ := firstUsable(one.answer.Result.Directives)
	if chosen.Kind == "DIRECT" {
		return &answer{by: report.DecidedByScript}
	}
	scheme := schemeOfDirective(chosen.Kind)
	if scheme == "" {
		return untold("the automatic configuration script picks a SOCKS proxy, and what this program makes of one was " +
			"not measured")
	}
	return &answer{by: report.DecidedByScript,
		server: &report.ProxyServer{Scheme: scheme, Address: chosen.Endpoint}}
}

// accountScript is the script a program following the account's settings runs:
// the one automatic discovery finds, and then the one the settings name - the
// order probe S39 measured. The text says why neither could be told.
func (s surroundings) accountScript(account Lens) (*script, string) {
	if account.AutoDetect == On {
		switch {
		case !s.discovery.settled():
			return nil, "automatic proxy discovery is on in this account's settings, and whether it finds a script was " +
				"not established"
		case s.discovery.Outcome == DiscoveryFound && s.discovery.DisableWpad == Unasked:
			return nil, "automatic proxy discovery finds a script, and whether this machine keeps programs from using it " +
				"could not be read"
		case s.discovery.Outcome == DiscoveryFound && s.discovery.DisableWpad == Off:
			return s.scriptWhere(func(one script) bool { return one.discovery.Outcome == DiscoveryFound }), ""
		}
	}
	return s.scriptWhere(func(one script) bool { return slices.Contains(one.namedBy, account.Stack.String()) }), ""
}

func (s surroundings) scriptWhere(is func(script) bool) *script {
	if at := slices.IndexFunc(s.scripts, is); at >= 0 {
		return &s.scripts[at]
	}
	return nil
}

// account is the place on this machine that holds the account's proxy settings.
// Linux has none that programs agree on.
func (s surroundings) account() (Lens, bool) {
	at := slices.IndexFunc(s.lenses, func(l Lens) bool { return l.Stack == StackWinINET || l.Stack == StackMacSystem })
	if at < 0 {
		return Lens{}, false
	}
	return s.lenses[at], true
}

// namedHere is the proxy this machine names for the target, for a program that
// reads neither place: the variables first, because they are the narrower word,
// and then the account's settings.
//
// NOTHING IS GONE PAST WHERE NO_PROXY LISTS THE TARGET. Somebody said this
// address is to be reached without a proxy, and a program doing so is doing
// what they said, whether or not it reads that list.
func (s surroundings) namedHere() *report.PassedProxy {
	h := habits[HabitCurl]
	h.lowerHTTP = false
	if list, _ := s.noProxy(h); list != "" {
		if excused, err := Bypasses(RuleNoProxyCurl, list, s.target); err != nil || excused {
			return nil
		}
	}
	if name, value := s.variableFor(h); value != "" {
		if server, ok := parseServer(value); ok {
			return &report.PassedProxy{NamedBy: report.DecidedByEnvironment, Variable: name, Server: *reported(server)}
		}
	}
	return s.accountsProxy(systemScripts)
}

// accountsProxy is the proxy the account's settings lead to for the target, as
// Windows itself reads them, and nil when there is none or it was not told.
//
// A PROGRAM THAT READS THE SETTINGS WITHOUT THE SCRIPT GOES PAST THE PROXY AND
// NOT PAST THE SCRIPT, so what it takes from there is asked for.
func (s surroundings) accountsProxy(use systemUse) *report.PassedProxy {
	account, there := s.account()
	if !there || !account.Read {
		return nil
	}
	var found *answer
	if use == systemScripts {
		found = s.scriptAnswer(account)
	}
	if found == nil {
		found = s.serverAnswer(account, habit{systemExcuses: byRules(RuleWinINET)})
	}
	if found == nil || found.why != "" || found.server == nil {
		return nil
	}
	return &report.PassedProxy{NamedBy: found.by, Server: *found.server}
}

// variable reads one variable, and a run with no way to read any has none.
func (i Installed) variable(name string) (string, bool) {
	if i.Lookup == nil {
		return "", false
	}
	return i.Lookup(name)
}

// spelled is the name a variable is set under. Windows reads names in any case,
// so a program asking for https_proxy finds HTTPS_PROXY, and the row has to
// name the one a person will see.
func (i Installed) spelled(name string) string {
	if slices.Contains(i.Names, name) {
		return name
	}
	if at := slices.IndexFunc(i.Names, func(held string) bool { return strings.EqualFold(held, name) }); at >= 0 {
		return i.Names[at]
	}
	return name
}

// reported is a proxy as a program's row names it. The protocol goes: it says
// which addresses an entry of a list is for, and the row is about one address.
func reported(server Server) *report.ProxyServer {
	out := serverOf(server)
	out.Protocol = ""
	return &out
}

func inFile(path string) string {
	if path == "" {
		return ""
	}
	return " in " + path
}
