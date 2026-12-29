package proxy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// The three proxies of these tests, one for each kind of place that names one,
// so a row says by the address alone where it was taken from.
const (
	accountProxy  = "account.example:3128"
	variableProxy = "variable.example:3128"
	ownProxy      = "own.example:3128"
)

// everyProgram is one program of each kind probe S51 ran, under a name of its
// own where the report gives two of them one name.
func everyProgram() []Program {
	programs := []Program{
		{Name: "git", Habit: HabitGit}, {Name: "curl", Habit: HabitCurl}, {Name: "node", Habit: HabitNode},
		{Name: "npm", Habit: HabitNpm}, {Name: "yarn1", Habit: HabitYarnClassic}, {Name: "yarn4", Habit: HabitYarnModern},
		{Name: "pnpm", Habit: HabitPnpm}, {Name: "python", Habit: HabitPython}, {Name: "pip", Habit: HabitRequests},
		{Name: "azure-cli", Habit: HabitRequests}, {Name: "gcloud", Habit: HabitRequests},
		{Name: "conda", Habit: HabitRequests}, {Name: "aws-cli", Habit: HabitPython}, {Name: "java", Habit: HabitJava},
		{Name: "pwsh", Habit: HabitPowerShell}, {Name: "powershell", Habit: HabitWindowsPowerShell},
	}
	for i := range programs {
		programs[i].Path = "/programs/" + programs[i].Name
	}
	return programs
}

// keepOwn are the programs with a proxy setting of their own that S51 made.
const keepOwn = "git curl npm yarn1 yarn4 pnpm pip gcloud conda"

// machine is what a test says about a computer.
type machine struct {
	os       string
	account  *Lens
	script   string
	env      map[string]string
	programs []Program
	target   Target
	found    *Discovery
}

// rowsOn walks the layer on that computer and returns the row of each program.
func rowsOn(t *testing.T, m machine) map[string]report.ProgramRoute {
	t.Helper()
	rows := map[string]report.ProgramRoute{}
	for _, finding := range layerOn(t, m, nil).Findings {
		if finding.ProgramRoute == nil {
			continue
		}
		if broken := finding.Breach(); broken != "" {
			t.Errorf("%s: %s", finding.ProgramRoute.Program, broken)
		}
		rows[finding.ProgramRoute.Program] = *finding.ProgramRoute
	}
	return rows
}

// layerOn walks the layer on that computer. ask answers for its proxies.
func layerOn(t *testing.T, m machine, ask ChallengeAsk) Result {
	t.Helper()
	if m.os == "" {
		m.os = "windows"
	}
	if m.target == (Target{}) {
		m.target = target
	}
	if m.programs == nil {
		m.programs = everyProgram()
	}
	lenses := []Lens{silentLens(StackEnvironment)}
	if m.account != nil {
		lenses = append(lenses, *m.account)
	}
	in := Input{Lenses: lensesOf(lenses...), Target: m.target, Challenge: ask,
		Programs: func() Installed { return installedOn(m) }}
	if m.script != "" {
		in.Evaluate = answering(nil, answeredWith(m.script))
	}
	if m.found != nil {
		in.Discover = discovering(nil, *m.found)
	}
	return discoverLayer(t, in)
}

// installedOn reads the variables as the platform does: in any case on Windows,
// and as they are spelled elsewhere.
func installedOn(m machine) Installed {
	installed := Installed{OS: m.os, Programs: m.programs, Lookup: func(name string) (string, bool) {
		for held, value := range m.env {
			if held == name || m.os == "windows" && strings.EqualFold(held, name) {
				return value, true
			}
		}
		return "", false
	}}
	for name := range m.env {
		installed.Names = append(installed.Names, name)
	}
	return installed
}

func accountWith(change func(*Lens)) *Lens {
	lens := namingLens(StackWinINET, accountProxy)
	if change != nil {
		change(&lens)
	}
	return &lens
}

func accountScript() *Lens {
	lens := silentLens(StackWinINET)
	lens.PACURL = namedURL
	return &lens
}

// wayOf is where a request of the program goes, in the letters S51 used: the
// account's proxy, the variable's, its own, or straight to the server.
func wayOf(row report.ProgramRoute) string {
	switch {
	case row.Route == report.RouteUndetermined:
		return "unknown"
	case row.Proxy == nil:
		return "direct"
	}
	return strings.TrimSuffix(row.Proxy.Address, ".example:3128")
}

// disagreements lists the programs that go another way than wanted. want names
// the programs of each way, and the rest are wanted direct.
func disagreements(rows map[string]report.ProgramRoute, want map[string]string) []string {
	ways := map[string]string{}
	for way, names := range want {
		for _, name := range strings.Fields(names) {
			ways[name] = way
		}
	}
	var wrong []string
	for name, row := range rows {
		wanted := ways[name]
		if wanted == "" {
			wanted = "direct"
		}
		if got := wayOf(row); got != wanted {
			wrong = append(wrong, fmt.Sprintf("%s goes %s and was measured %s", name, got, wanted))
		}
	}
	slices.Sort(wrong)
	return wrong
}

// withOwn gives the named programs a proxy of their own.
func withOwn(names string) []Program {
	programs := everyProgram()
	for i := range programs {
		if slices.Contains(strings.Fields(names), programs[i].Name) {
			programs[i].Own = &OwnProxy{Value: "http://" + ownProxy, Setting: "proxy", File: "/home/jdoe/settings"}
		}
	}
	return programs
}

func following(name string) []Program {
	programs := everyProgram()
	for i := range programs {
		programs[i].Follows = programs[i].Name == name
	}
	return programs
}

// TestEveryProgramGoesTheWayItWasMeasuredToGo is the table of probe S51: what
// reached which proxy on Windows Server 2025, 265 runs of real programs on
// 2026-12-24, for an address that begins with https://.
//
// THE CANARY IS THE FIRST LINE READ WITH ANOTHER ANSWER. A comparison that
// passes for that one compares nothing.
func TestEveryProgramGoesTheWayItWasMeasuredToGo(t *testing.T) {
	const (
		family    = "python pip azure-cli gcloud conda aws-cli"
		listening = "pwsh powershell"
	)
	https := map[string]string{"HTTPS_PROXY": "http://" + variableProxy}
	with := func(more ...string) map[string]string {
		env := map[string]string{"HTTPS_PROXY": "http://" + variableProxy}
		for i := 0; i < len(more); i += 2 {
			env[more[i]] = more[i+1]
		}
		return env
	}
	excusing := func(list string) *Lens { return accountWith(func(l *Lens) { l.Bypass = list }) }
	only := func(protocol string) *Lens { return accountWith(func(l *Lens) { l.Servers[0].Protocol = protocol }) }

	cases := []struct {
		name string
		on   machine
		want map[string]string
	}{
		{"a proxy in the account's settings", machine{account: accountWith(nil)}, map[string]string{"account": family + " " + listening}},
		{"nothing set", machine{account: func() *Lens { l := silentLens(StackWinINET); return &l }()}, nil},
		{"a script in the account's settings", machine{account: accountScript(), script: "PROXY " + accountProxy},
			map[string]string{"account": listening}},
		{"the address on the account's exception list", machine{account: excusing("api.example.com")}, nil},
		{"a wildcard on that list", machine{account: excusing("*.example.com")}, nil},
		{"a proxy for https:// alone", machine{account: only("https")}, map[string]string{"account": family + " " + listening}},
		{"a proxy for http:// alone", machine{account: only("http")}, nil},
		{"HTTPS_PROXY", machine{env: https}, map[string]string{"variable": "git curl npm yarn1 pnpm pwsh " + family}},
		{"HTTPS_PROXY beside the account's settings", machine{account: accountWith(nil), env: https},
			map[string]string{"variable": "git curl npm yarn1 pnpm pwsh " + family, "account": "powershell"}},
		{"HTTP_PROXY alone", machine{account: accountWith(nil), env: map[string]string{"HTTP_PROXY": "http://" + variableProxy}},
			map[string]string{"variable": "yarn1", "account": "powershell"}},
		{"ALL_PROXY alone", machine{account: accountWith(nil), env: map[string]string{"ALL_PROXY": "http://" + variableProxy}},
			map[string]string{"variable": "git curl pip azure-cli gcloud conda pwsh", "account": "powershell"}},
		{"NO_PROXY naming another host", machine{account: accountWith(nil), env: map[string]string{"NO_PROXY": "other.test"}},
			map[string]string{"account": listening}},
		{"NO_PROXY naming this one", machine{account: accountWith(nil), env: map[string]string{"NO_PROXY": "api.example.com"}},
			map[string]string{"account": listening}},
		{"NO_PROXY naming this one beside HTTPS_PROXY", machine{env: with("NO_PROXY", "api.example.com")}, nil},
		{"node told to read the variables, and only the settings there", machine{account: accountWith(nil),
			env: map[string]string{"NODE_USE_ENV_PROXY": "1"}, programs: following("node")}, map[string]string{"account": listening}},
		{"node told to read the variables", machine{env: with("NODE_USE_ENV_PROXY", "1"), programs: following("node")},
			map[string]string{"variable": "node git curl npm yarn1 pnpm pwsh " + family}},
		{"java told to follow the settings", machine{account: accountWith(nil), programs: following("java")},
			map[string]string{"account": "java " + family + " " + listening}},
		{"java told to follow the settings with a script", machine{account: accountScript(), script: "PROXY " + accountProxy,
			programs: following("java")}, map[string]string{"account": "java " + listening}},
		{"java given a proxy", machine{account: accountWith(nil), programs: withOwn("java")},
			map[string]string{"own": "java", "account": family + " " + listening}},
		{"settings of their own", machine{account: accountWith(nil), programs: withOwn(keepOwn)},
			map[string]string{"own": keepOwn, "account": "python azure-cli aws-cli " + listening}},
		{"settings of their own beside HTTPS_PROXY", machine{account: accountWith(nil), env: https, programs: withOwn(keepOwn)},
			map[string]string{"own": keepOwn, "variable": "python azure-cli aws-cli pwsh", "account": "powershell"}},
		{"settings of their own beside a script", machine{account: accountScript(), script: "PROXY " + accountProxy,
			programs: withOwn(keepOwn)}, map[string]string{"own": keepOwn, "account": listening}},
		{"settings of their own and NO_PROXY naming this address", machine{account: accountWith(nil),
			env: map[string]string{"NO_PROXY": "api.example.com"}, programs: withOwn(keepOwn)},
			map[string]string{"own": "yarn1 yarn4 pip gcloud conda", "account": listening}},
	}

	if planted := disagreements(rowsOn(t, cases[0].on), map[string]string{"account": family + " git " + listening}); len(planted) != 1 {
		t.Fatalf("canary: git wanted through the account's proxy gave %q", planted)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rows := rowsOn(t, c.on)
			if len(rows) != len(everyProgram()) {
				t.Fatalf("%d programs have a row and %d are here", len(rows), len(everyProgram()))
			}
			for _, wrong := range disagreements(rows, c.want) {
				t.Error(wrong)
			}
		})
	}
}

// TestWhatOnlyTheSourcesSettleAboutTheVariables is what S51 did not run: an
// address that begins with http://, variables spelled in two cases, and one set
// to nothing. Each is from the source cited beside the table of habits.
func TestWhatOnlyTheSourcesSettleAboutTheVariables(t *testing.T) {
	plain := Target{Scheme: "http", Host: "api.example.com", Port: "80"}
	variable, other := "http://"+variableProxy, "http://"+accountProxy
	for _, c := range []struct {
		name string
		on   machine
		want map[string]string
	}{
		{"http:// and HTTP_PROXY in upper case, which git and curl pass over", machine{os: "linux", target: plain,
			env: map[string]string{"HTTP_PROXY": variable}},
			map[string]string{"variable": "npm yarn1 pnpm python pip azure-cli gcloud conda aws-cli pwsh"}},
		{"http:// and http_proxy in lower case", machine{os: "linux", target: plain, env: map[string]string{"http_proxy": variable}},
			map[string]string{"variable": "git curl npm yarn1 pnpm python pip azure-cli gcloud conda aws-cli pwsh"}},
		{"http:// and both, where npm and pnpm take the https one", machine{os: "linux", target: plain,
			env: map[string]string{"http_proxy": other, "https_proxy": variable}},
			map[string]string{"variable": "npm pnpm", "account": "git curl yarn1 python pip azure-cli gcloud conda aws-cli pwsh"}},
		{"both spellings, where yarn 1 alone takes the upper case one", machine{os: "linux",
			env: map[string]string{"HTTPS_PROXY": other, "https_proxy": variable}},
			map[string]string{"account": "yarn1", "variable": "git curl npm pnpm python pip azure-cli gcloud conda aws-cli pwsh"}},
		{"the lower case one set to nothing, which is an answer to git and hides the other from Python", machine{os: "linux",
			env: map[string]string{"HTTPS_PROXY": variable, "https_proxy": ""}},
			map[string]string{"variable": "curl npm yarn1 pnpm pwsh"}},
		{"the variable called just proxy, which npm and pnpm read for http://", machine{os: "linux", target: plain,
			env: map[string]string{"proxy": variable}}, map[string]string{"variable": "npm pnpm"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, wrong := range disagreements(rowsOn(t, c.on), c.want) {
				t.Error(wrong)
			}
		})
	}
}

// TestARowSaysWhatDecidesAndWhichProxyIsGonePast reads the sentences whole,
// because they are what a person gets.
func TestARowSaysWhatDecidesAndWhichProxyIsGonePast(t *testing.T) {
	https := map[string]string{"HTTPS_PROXY": "http://" + variableProxy}
	script := machine{account: accountScript(), script: "PROXY " + accountProxy}
	for _, c := range []struct {
		name, program string
		on            machine
		says, past    string
	}{
		{"past the account's proxy", "git", machine{account: accountWith(nil)},
			"git goes straight to the server: it does not read this account's proxy settings, which name a proxy for this address", accountProxy},
		{"past the script's proxy", "curl", script, "curl goes straight to the server: it does not read the automatic " +
			"configuration script this account's settings lead to, which picks a proxy for this address", accountProxy},
		{"past the variable's proxy", "node", machine{env: https},
			"node goes straight to the server: it does not read HTTPS_PROXY, which names a proxy for this address", variableProxy},
		{"the variable is the narrower word", "yarn4", machine{account: accountWith(nil), env: https},
			"yarn4 goes straight to the server: it does not read HTTPS_PROXY, which names a proxy for this address", variableProxy},
		{"kept from the settings by a variable", "pip", machine{account: accountWith(nil),
			env: map[string]string{"PIP_PROXY": "", "NO_PROXY": "other.test"}}, "pip goes straight to the server: with NO_PROXY set " +
			"it does not read this account's proxy settings, which name a proxy for this address", accountProxy},
		{"python and the script it never reads", "python", script, "python goes straight to the server: it does not read the " +
			"automatic configuration script this account's settings lead to, which picks a proxy for this address", accountProxy},
		{"no proxy anywhere", "git", machine{}, "git goes straight to the server: no place it reads names a proxy for this address", ""},
		{"told to by NO_PROXY", "curl", machine{env: map[string]string{"HTTPS_PROXY": "http://" + variableProxy, "no_proxy": ".example.com"}},
			"curl goes straight to the server: no_proxy leaves this address out of the proxy", ""},
		{"somebody else told to, and nothing is gone past", "node", machine{env: map[string]string{
			"HTTPS_PROXY": "http://" + variableProxy, "NO_PROXY": ".example.com"}},
			"node goes straight to the server: no place it reads names a proxy for this address", ""},
		{"told to by the account's list", "powershell", machine{account: accountWith(func(l *Lens) { l.Bypass = "*.example.com" })},
			"powershell goes straight to the server: this account's proxy settings leave this address out of the proxy", ""},
		{"told to by the script", "pwsh", machine{account: accountScript(), script: "DIRECT"},
			"pwsh goes straight to the server: the automatic configuration script sends this address past every proxy", ""},
		{"through the account's proxy", "pwsh", machine{account: accountWith(nil)}, "pwsh goes through the proxy in this account's proxy settings", ""},
		{"through the script's proxy", "pwsh", script, "pwsh goes through the proxy the automatic configuration script picks for this address", ""},
		{"through the variable's proxy", "git", machine{env: https}, "git goes through the proxy HTTPS_PROXY names", ""},
		{"through its own", "npm", machine{programs: withOwn("npm")}, "npm goes through the proxy in its own settings (proxy in /home/jdoe/settings)", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := rowsOn(t, c.on)[c.program]
			if got := report.ProgramRouteSaid([]string{c.program}, row); got != c.says {
				t.Errorf("says\n  %s\nwant\n  %s", got, c.says)
			}
			past := ""
			if row.GoesPast != nil {
				past = row.GoesPast.Server.Address
			}
			if past != c.past {
				t.Errorf("goes past %q, want %q", past, c.past)
			}
		})
	}
}

// TestTheOwnSettingsOfAProgram: a setting that names none on purpose, a list
// beside a proxy, and a value that is no proxy.
func TestTheOwnSettingsOfAProgram(t *testing.T) {
	own := func(habit Habit, value string, list *OwnExceptions) []Program {
		return []Program{{Name: "one", Path: "/programs/one", Habit: habit,
			Own: &OwnProxy{Value: value, Setting: "proxy", File: "/home/jdoe/settings"}, Exceptions: list}}
	}
	named := &OwnExceptions{List: "api.example.com", Setting: "noproxy", File: "/home/jdoe/settings"}
	https := map[string]string{"HTTPS_PROXY": "http://" + variableProxy}
	for _, c := range []struct {
		name     string
		programs []Program
		env      map[string]string
		says     string
	}{
		{"set to none", own(HabitGit, "", nil), https,
			"one goes straight to the server: its own settings leave this address out of the proxy (proxy in /home/jdoe/settings)"},
		{"a list beside it", own(HabitNpm, "http://"+ownProxy, named), nil,
			"one goes straight to the server: its own settings leave this address out of the proxy (noproxy in /home/jdoe/settings)"},
		{"a list of its own stands in for NO_PROXY", own(HabitNpm, "http://"+ownProxy,
			&OwnExceptions{List: "other.test", Setting: "noproxy", File: "/home/jdoe/settings"}), map[string]string{"NO_PROXY": "api.example.com"},
			"one goes through the proxy in its own settings (proxy in /home/jdoe/settings)"},
		{"a list of its own beside the variable", []Program{{Name: "one", Path: "/programs/one", Habit: HabitNpm, Exceptions: named}}, https,
			"one goes straight to the server: its own settings leave this address out of the proxy (noproxy in /home/jdoe/settings)"},
		{"no proxy at all", own(HabitGit, "http://", nil), nil,
			"which way one goes was not established: proxy in /home/jdoe/settings names no proxy in a form this program reads"},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := rowsOn(t, machine{programs: c.programs, env: c.env})["one"]
			if got := report.ProgramRouteSaid([]string{"one"}, row); got != c.says {
				t.Errorf("says\n  %s\nwant\n  %s", got, c.says)
			}
		})
	}
}

// TestARouteThatCouldNotBeToldSaysWhy: inviolable rule 15 for these rows.
func TestARouteThatCouldNotBeToldSaysWhy(t *testing.T) {
	searching := func() *Lens { l := searchingLens(StackWinINET); return &l }
	for _, c := range []struct {
		name, program string
		on            machine
		why           string
	}{
		{"no habit", "new", machine{programs: []Program{{Name: "new", Path: "/programs/new"}}}, "a gap in certdoctor"},
		{"its settings were not read", "npm", machine{programs: []Program{{Name: "npm", Path: "/programs/npm", Habit: HabitNpm,
			Unread: "line 3 of its settings could not be read"}}}, "line 3"},
		{"the account's settings were not read", "python", machine{account: &Lens{Stack: StackWinINET, Source: "test",
			Detail: "Windows refused"}}, "Windows refused"},
		{"the script did not answer", "pwsh", machine{account: accountScript()}, "the row of that script says why"},
		{"the script picks a SOCKS proxy", "pwsh", machine{account: accountScript(), script: "SOCKS5 socks.example:1080"}, "SOCKS"},
		{"the settings name only a SOCKS proxy", "python", machine{account: accountWith(func(l *Lens) {
			l.Servers = []Server{{Protocol: "socks", Address: "socks.example:1080"}}
		})}, "SOCKS"},
		{"discovery was not asked", "powershell", machine{account: searching()}, "was not established"},
		{"discovery found a script and its switch was not read", "pwsh", machine{account: searching(), script: "PROXY " + accountProxy,
			found: &Discovery{Outcome: DiscoveryFound, URL: discoveredURL, Source: NamedByDHCP}}, "could not be read"},
		{"releases differ on the list", "pip", machine{env: map[string]string{"HTTPS_PROXY": "http://" + variableProxy,
			"NO_PROXY": "ample.com"}}, "releases of this program read it differently"},
		{"a list it does not follow", "python", machine{account: accountWith(func(l *Lens) { l.Bypass = "[ab]*" })}, "does not follow"},
		{"a variable that is no proxy", "git", machine{env: map[string]string{"HTTPS_PROXY": "http://"}}, "HTTPS_PROXY names no proxy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := rowsOn(t, c.on)[c.program]
			if row.Route != report.RouteUndetermined || !strings.Contains(row.Detail, c.why) {
				t.Errorf("came back %s: %q, want a reason with %q", row.Route, row.Detail, c.why)
			}
		})
	}
}

// TestAScriptWindowsFindsItselfIsUsedUnlessTheMachineForbidsIt: the programs
// that follow the account's settings use a discovered script, and not when
// DisableWpad is on - what D29 and probe S39 settled for this layer.
func TestAScriptWindowsFindsItselfIsUsedUnlessTheMachineForbidsIt(t *testing.T) {
	searching := searchingLens(StackWinINET)
	for _, c := range []struct {
		disabled Tristate
		want     map[string]string
	}{{Off, map[string]string{"account": "pwsh powershell"}}, {On, nil}} {
		found := foundBy(NamedByDHCP, c.disabled)
		rows := rowsOn(t, machine{account: &searching, script: "PROXY " + accountProxy, found: &found})
		for _, wrong := range disagreements(rows, c.want) {
			t.Errorf("DisableWpad %v: %s", c.disabled, wrong)
		}
	}
}

// TestAMacReadsItsOwnExceptionsList: there the place is macOS, whose list has a
// rule of its own, and the programs that read the account's settings read it by
// that rule.
func TestAMacReadsItsOwnExceptionsList(t *testing.T) {
	lens := namingLens(StackMacSystem, accountProxy)
	lens.Rule, lens.Bypass = RuleExceptionsList, "*.example.com"
	python := []Program{{Name: "python", Path: "/usr/bin/python3", Habit: HabitPython}}
	if way := wayOf(rowsOn(t, machine{os: "darwin", account: &lens, programs: python})["python"]); way != "direct" {
		t.Errorf("an address on the list goes %s", way)
	}
	lens.Bypass = "*.other.test"
	if way := wayOf(rowsOn(t, machine{os: "darwin", account: &lens, programs: python})["python"]); way != "account" {
		t.Errorf("an address that is not on the list goes %s", way)
	}
}

// TestALayerThatPassedWarnsOverAProgramGoingPastTheProxy is the change of grade
// ADR191 makes, and its limits: an answer that is not one stays what it was, and
// a machine whose programs go where it says keeps its pass.
func TestALayerThatPassedWarnsOverAProgramGoingPastTheProxy(t *testing.T) {
	git := []Program{{Name: "git", Path: "/programs/git", Habit: HabitGit}}
	pwsh := []Program{{Name: "pwsh", Path: "/programs/pwsh", Habit: HabitPowerShell}}
	const said = "of the 1 program(s) found here, these connect to the server without the proxy this machine names for it: git"
	account := namingLens(StackWinINET, accountProxy)
	for _, c := range []struct {
		name     string
		lenses   []Lens
		programs []Program
		want     status.Status
		added    bool
	}{
		{"git goes past it", []Lens{account}, git, status.Warn, true},
		{"everything here goes through it", []Lens{account}, pwsh, status.Pass, false},
		{"no program here", []Lens{account}, nil, status.Pass, false},
		{"places that disagree, which is a warning already", []Lens{account, silentLens(StackEnvironment)}, git, status.Warn, true},
	} {
		result := askWithProxy(t, Input{Lenses: lensesOf(c.lenses...), Target: target,
			Programs: func() Installed { return Installed{OS: "windows", Programs: c.programs} }},
			answeringProxy(nil, ChallengeAnswer{Asked: true, Status: 200}))
		if result.Status != c.want || strings.Contains(result.Detail, said) != c.added {
			t.Errorf("%s: %s %q, want %s", c.name, result.Status, result.Detail, c.want)
		}
	}
}

// TestOnlyAnAnswerIsAddedTo: a layer that could not tell, or that found the
// proxy broken, keeps its status and its own words over a program going past.
func TestOnlyAnAnswerIsAddedTo(t *testing.T) {
	row := rowsOn(t, machine{account: accountWith(nil)})["git"]
	if row.GoesPast == nil {
		t.Fatal("git goes past nothing, so this asks nothing")
	}
	rows := []report.Finding{{ProgramRoute: &row}}
	for before, after := range map[status.Status]status.Status{
		status.Pass: status.Warn, status.Warn: status.Warn, status.Unknown: status.Unknown, status.Fail: status.Fail,
	} {
		got := warnOfPassing(Result{Status: before, Detail: "why"}, rows)
		if added := got.Detail != "why"; got.Status != after || added != (after == status.Warn) {
			t.Errorf("%s became %s %q, want %s", before, got.Status, got.Detail, after)
		}
	}
}

// TestALayerWithoutThePortHasNoProgramRows: a run wired without it says nothing
// about programs, rather than that there are none.
func TestALayerWithoutThePortHasNoProgramRows(t *testing.T) {
	in := Input{Lenses: lensesOf(silentLens(StackEnvironment)), Target: target}
	ctx := context.Background()
	for _, finding := range Ask(ctx, in, Read(ctx, in)).Findings {
		if finding.ProgramRoute != nil {
			t.Errorf("a row about %s from no port", finding.ProgramRoute.Program)
		}
	}
}
