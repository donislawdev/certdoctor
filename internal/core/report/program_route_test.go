package report

import (
	"slices"
	"strings"
	"testing"
)

// goingPast is a program that connects straight to the server while the
// settings of the account name a proxy, with a command for it.
func goingPast() ProgramRoute {
	return ProgramRoute{
		Program: "git", Path: "/usr/bin/git", Route: RouteDirect, DecidedBy: DecidedByNothing,
		GoesPast: &PassedProxy{NamedBy: DecidedBySystemSettings, Server: ProxyServer{Address: "proxy.example:8080"}},
		Fix:      &Fix{Command: "git config --global http.proxy http://proxy.example:8080", Placeholders: []string{}},
	}
}

// goingThrough is a program a variable sends through a proxy.
func goingThrough() ProgramRoute {
	return ProgramRoute{
		Program: "curl", Path: "/usr/bin/curl", Route: RouteProxy, DecidedBy: DecidedByEnvironment, Setting: "HTTPS_PROXY",
		Proxy: &ProxyServer{Address: "proxy.example:8080"},
	}
}

// decided is the row with another place that settled it.
func decided(r ProgramRoute, by RouteDecider) ProgramRoute {
	r.DecidedBy = by
	return r
}

// pastOf is a program that goes past this proxy.
func pastOf(p PassedProxy) ProgramRoute {
	row := goingPast()
	row.GoesPast = &p
	return row
}

func notEstablished() ProgramRoute {
	return ProgramRoute{Program: "java", Path: "/usr/bin/java", Route: RouteUndetermined, Detail: "nobody said"}
}

func programFinding(r ProgramRoute) Finding {
	return Finding{Kind: FindingProgramRoute, Source: SourceDerived, Summary: ProgramRouteSaid([]string{r.Program}, r),
		ProgramRoute: &r}
}

// TestAProgramRowIsRefusedWhenItsPartsContradictEachOther: each case is a whole
// row with one thing changed, so it is refused for that and for nothing else.
//
// THE CANARIES ARE THE THREE ROWS ITSELF, which are accepted unchanged.
func TestAProgramRowIsRefusedWhenItsPartsContradictEachOther(t *testing.T) {
	for _, whole := range []func() ProgramRoute{goingPast, goingThrough, notEstablished} {
		if broken := programFinding(whole()).Breach(); broken != "" {
			t.Fatalf("canary: a whole row is refused: %s", broken)
		}
	}
	for _, c := range []struct {
		name   string
		whole  func() ProgramRoute
		change func(*ProgramRoute)
		says   string
	}{
		{"no program", goingPast, func(r *ProgramRoute) { r.Program = "" }, "without naming the program"},
		{"no file", goingPast, func(r *ProgramRoute) { r.Path = "" }, "names no file"},
		{"no such route", goingPast, func(r *ProgramRoute) { r.Route = "sideways" }, "outside the registry"},
		{"no such decider", goingPast, func(r *ProgramRoute) { r.DecidedBy = "mood" }, "outside the registry"},
		{"not told, and no reason", notEstablished, func(r *ProgramRoute) { r.Detail = "" }, "does not say why"},
		{"not told, and an answer", notEstablished, func(r *ProgramRoute) { r.Setting = "HTTPS_PROXY" }, "reports what decided it"},
		{"told, and why it was not", goingPast, func(r *ProgramRoute) { r.Detail = "nobody said" }, "why that could not be told"},
		{"a variable without its name", goingThrough, func(r *ProgramRoute) { r.Setting = "" }, "does not name it"},
		{"a file without its setting", goingPast, func(r *ProgramRoute) { r.SettingFile = "/etc/gitconfig" }, "does not name it"},
		{"a proxy it does not name", goingThrough, func(r *ProgramRoute) { r.Proxy = nil }, "a proxy it does not name"},
		{"a proxy with no address", goingThrough, func(r *ProgramRoute) { r.Proxy = &ProxyServer{} }, "a proxy it does not name"},
		{"a proxy nothing decided on", goingThrough, func(r *ProgramRoute) { r.DecidedBy, r.Setting = DecidedByNothing, "" }, "nothing decided on"},
		{"straight, and through one", goingPast, func(r *ProgramRoute) { r.Proxy = &ProxyServer{Address: "p:1"} }, "names a proxy it goes through"},
		{"a command and nothing gone past", goingPast, func(r *ProgramRoute) { r.GoesPast = nil }, "it is not going past"},
		{"through one and past one", goingThrough, func(r *ProgramRoute) { r.GoesPast = goingPast().GoesPast }, "past a proxy and through one"},
		{"past one with no address", goingPast, func(r *ProgramRoute) { r.GoesPast.Server.Address = "" }, "does not name it"},
		{"past one no place names", goingPast, func(r *ProgramRoute) { r.GoesPast.NamedBy = DecidedByNothing }, "no place a machine names one in"},
		{"past one from another program's settings", goingPast, func(r *ProgramRoute) { r.GoesPast.NamedBy = DecidedByOwnSettings }, "no place a machine names one in"},
		{"past a variable's proxy without the variable", goingPast, func(r *ProgramRoute) { r.GoesPast.NamedBy = DecidedByEnvironment }, "without naming the variable"},
		{"a variable for a proxy the settings name", goingPast, func(r *ProgramRoute) { r.GoesPast.Variable = "HTTPS_PROXY" }, "without naming the variable"},
		{"an empty command", goingPast, func(r *ProgramRoute) { r.Fix.Command = "" }, "command"},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := c.whole()
			c.change(&row)
			if broken := programFinding(row).Breach(); !strings.Contains(broken, c.says) {
				t.Errorf("refused with %q, want %q in it", broken, c.says)
			}
		})
	}
}

// TestTheSentenceAgreesWithHowManyProgramsItIsAbout: a joined line reads as a
// sentence about all of them.
func TestTheSentenceAgreesWithHowManyProgramsItIsAbout(t *testing.T) {
	own := goingThrough()
	own.DecidedBy, own.Setting, own.SettingFile = DecidedByOwnSettings, "https-proxy", "/home/jdoe/.npmrc"
	excused := own
	excused.Route, excused.Proxy = RouteDirect, nil
	kept := goingPast()
	kept.DecidedBy, kept.Setting = DecidedByEnvironment, "NO_PROXY"
	unnamed := goingPast()
	unnamed.GoesPast, unnamed.Fix = nil, nil
	listed := decided(unnamed, DecidedByEnvironment)
	listed.Setting = "NO_PROXY"
	emptied := listed
	emptied.Setting = "HTTPS_PROXY"
	for _, c := range []struct {
		row      ProgramRoute
		programs []string
		says     string
	}{
		{notEstablished(), []string{"java"}, "which way java goes was not established: nobody said"},
		{notEstablished(), []string{"java", "npm"}, "which way java and npm go was not established: nobody said"},
		{own, []string{"npm"}, "npm goes through the proxy in its own settings (https-proxy in /home/jdoe/.npmrc)"},
		{own, []string{"npm", "pnpm"}, "npm and pnpm go through the proxy in their own settings (https-proxy in /home/jdoe/.npmrc)"},
		{excused, []string{"npm", "pnpm"}, "npm and pnpm go straight to the server: their own settings leave this address " +
			"out of the proxy (https-proxy in /home/jdoe/.npmrc)"},
		{goingThrough(), []string{"git", "curl", "npm"}, "git, curl and npm go through the proxy HTTPS_PROXY names"},
		{goingPast(), []string{"git", "curl"}, "git and curl go straight to the server: they do not read this account's " +
			"proxy settings, which name a proxy for this address"},
		{kept, []string{"pip", "conda"}, "pip and conda go straight to the server: with NO_PROXY set they do not read this " +
			"account's proxy settings, which name a proxy for this address"},
		{unnamed, []string{"git", "curl"}, "git and curl go straight to the server: no place they read names a proxy for this address"},
		{decided(goingThrough(), DecidedByScript), []string{"pwsh"}, "pwsh goes through the proxy the automatic " +
			"configuration script picks for this address"},
		{decided(goingThrough(), DecidedBySystemSettings), []string{"pip"}, "pip goes through the proxy in this account's " +
			"proxy settings"},
		{decided(unnamed, DecidedByScript), []string{"pwsh"}, "pwsh goes straight to the server: the automatic " +
			"configuration script sends this address past every proxy"},
		{decided(unnamed, DecidedBySystemSettings), []string{"pip"}, "pip goes straight to the server: this account's proxy " +
			"settings leave this address out of the proxy"},
		{emptied, []string{"git"}, "git goes straight to the server: HTTPS_PROXY is set to nothing, which it takes as no proxy"},
		{listed, []string{"curl"}, "curl goes straight to the server: NO_PROXY leaves this address out of the proxy"},
		{pastOf(PassedProxy{NamedBy: DecidedByScript}), []string{"git"}, "git goes straight to the server: it does not read " +
			"the automatic configuration script this account's settings lead to, which picks a proxy for this address"},
		{pastOf(PassedProxy{NamedBy: DecidedByEnvironment, Variable: "HTTPS_PROXY"}), []string{"node"}, "node goes straight " +
			"to the server: it does not read HTTPS_PROXY, which names a proxy for this address"},
	} {
		if got := ProgramRouteSaid(c.programs, c.row); got != c.says {
			t.Errorf("says\n  %s\nwant\n  %s", got, c.says)
		}
	}
}

// TestOnlyRowsThatSayTheSameAreOneLine: every part a person reads keeps two rows
// apart, and the program and its file do not.
func TestOnlyRowsThatSayTheSameAreOneLine(t *testing.T) {
	first, second := goingPast(), goingPast()
	second.Program, second.Path = "curl", "/usr/bin/curl"
	if !SaysTheSameRoute(first, second) {
		t.Fatal("two programs that go the same way are two lines")
	}
	for name, change := range map[string]func(*ProgramRoute){
		"the route":           func(r *ProgramRoute) { r.Route = RouteUndetermined },
		"what decides":        func(r *ProgramRoute) { r.DecidedBy = DecidedByEnvironment },
		"the setting":         func(r *ProgramRoute) { r.Setting = "NO_PROXY" },
		"its file":            func(r *ProgramRoute) { r.SettingFile = "/etc/gitconfig" },
		"the reason":          func(r *ProgramRoute) { r.Detail = "why" },
		"the proxy":           func(r *ProgramRoute) { r.Proxy = &ProxyServer{Address: "p:1"} },
		"the proxy gone past": func(r *ProgramRoute) { r.GoesPast.Server.Address = "other.example:8080" },
		"no proxy gone past":  func(r *ProgramRoute) { r.GoesPast = nil },
		"a note":              func(r *ProgramRoute) { r.Caveats = []string{"one more thing"} },
		"the command":         func(r *ProgramRoute) { r.Fix.Command = "setx HTTPS_PROXY http://proxy.example:8080" },
		"no command":          func(r *ProgramRoute) { r.Fix = nil },
	} {
		other := goingPast()
		change(&other)
		if SaysTheSameRoute(first, other) || SaysTheSameRoute(other, first) {
			t.Errorf("rows that differ in %s are one line", name)
		}
	}
	through, alike := goingThrough(), goingThrough()
	if !SaysTheSameRoute(through, alike) {
		t.Error("two programs through one proxy are two lines")
	}
}

// TestTheRoutesAndTheirDecidersAreClosedLists.
func TestTheRoutesAndTheirDecidersAreClosedLists(t *testing.T) {
	for _, r := range AllRoutes {
		if !r.Valid() || strings.TrimSpace(r.String()) == "" {
			t.Errorf("%q is on the list and is not valid", r)
		}
	}
	for _, d := range AllRouteDeciders {
		if !d.Valid() || strings.TrimSpace(d.String()) == "" {
			t.Errorf("%q is on the list and is not valid", d)
		}
	}
	if Route("").Valid() || RouteDecider("").Valid() {
		t.Error("the zero value is an accepted answer")
	}
	if len(slices.Compact(slices.Sorted(slices.Values(AllRoutes)))) != 3 || len(slices.Compact(slices.Sorted(slices.Values(AllRouteDeciders)))) != 5 {
		t.Error("a value is on its list twice, or one is missing")
	}
}
