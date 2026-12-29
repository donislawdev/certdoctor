package proxy

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// letThrough is a proxy that passes the question on, so nothing but the rules
// of the commands decides whether there is one.
func letThrough() ChallengeAsk {
	return answeringProxy(nil, ChallengeAnswer{Asked: true, Status: 200})
}

// namedPrograms is every program under the name the report gives it, because
// a command is chosen by it where two programs look for a proxy alike.
func namedPrograms(names ...string) []Program {
	habits := map[string]Habit{"yarn": HabitYarnClassic}
	for _, p := range everyProgram() {
		habits[p.Name] = p.Habit
	}
	programs := make([]Program, len(names))
	for i, name := range names {
		programs[i] = Program{Name: name, Path: "/programs/" + name, Habit: habits[name]}
	}
	return programs
}

func rowIn(t *testing.T, result Result, program string) report.ProgramRoute {
	t.Helper()
	for _, finding := range result.Findings {
		if finding.ProgramRoute != nil && finding.ProgramRoute.Program == program {
			return *finding.ProgramRoute
		}
	}
	t.Fatalf("no row about %s among %d finding(s)", program, len(result.Findings))
	return report.ProgramRoute{}
}

// TestTheCommandForEachProgramWordForWord pins every command this layer can
// offer. They are lines somebody runs on their own computer, so a changed letter
// is a change of the product, and probe S51 ran the ones for Windows.
func TestTheCommandForEachProgramWordForWord(t *testing.T) {
	account := machine{account: accountWith(nil)}
	variable := machine{env: map[string]string{"HTTPS_PROXY": "http://" + variableProxy}}
	// NO_PROXY keeps Python programs from the account's settings.
	kept := machine{account: accountWith(nil), env: map[string]string{"NO_PROXY": "other.test"}}
	onLinux := machine{os: "linux", env: map[string]string{"HTTPS_PROXY": "http://" + variableProxy}}
	// A script is read by nobody but PowerShell, Python included.
	script := machine{account: accountScript(), script: "PROXY " + accountProxy}
	onMac := func() machine {
		lens := namingLens(StackMacSystem, accountProxy)
		lens.Rule = RuleExceptionsList
		return machine{os: "darwin", account: &lens}
	}()
	elsewhere := account
	elsewhere.target = Target{Scheme: "https", Host: "git.example.com", Port: "8443"}

	for _, c := range []struct {
		program string
		on      machine
		want    string
	}{
		{"git", account, "git config --global http.https://api.example.com.proxy http://account.example:3128"},
		{"git", elsewhere, "git config --global http.https://git.example.com:8443.proxy http://account.example:3128"},
		{"npm", account, "npm config set https-proxy http://account.example:3128"},
		{"pnpm", account, "pnpm config set https-proxy http://account.example:3128"},
		{"yarn1", account, "yarn config set https-proxy http://account.example:3128"},
		{"yarn4", account, "yarn config set --home httpsProxy http://account.example:3128"},
		{"yarn4", variable, "yarn config set --home httpsProxy http://variable.example:3128"},
		{"pip", kept, "pip config set global.proxy http://account.example:3128"},
		{"conda", kept, "conda config --set proxy_servers.https http://account.example:3128"},
		{"curl", account, "setx HTTPS_PROXY http://account.example:3128"},
		{"python", script, "setx HTTPS_PROXY http://account.example:3128"},
		{"azure-cli", script, "setx HTTPS_PROXY http://account.example:3128"},
		{"gcloud", kept, "setx HTTPS_PROXY http://account.example:3128"},
		{"aws-cli", kept, "setx HTTPS_PROXY http://account.example:3128"},
		{"node", variable, "setx NODE_USE_ENV_PROXY 1"},
		{"node", onLinux, "export NODE_USE_ENV_PROXY=1"},
		{"java", account, "setx JAVA_TOOL_OPTIONS -Djava.net.useSystemProxies=true"},
		{"java", variable, `setx JAVA_TOOL_OPTIONS "-Dhttps.proxyHost=variable.example -Dhttps.proxyPort=3128"`},
		{"java", onLinux, `export JAVA_TOOL_OPTIONS="-Dhttps.proxyHost=variable.example -Dhttps.proxyPort=3128"`},
		{"git", onMac, "git config --global http.https://api.example.com.proxy http://account.example:3128"},
		{"curl", onMac, "export HTTPS_PROXY=http://account.example:3128"},
	} {
		c.on.programs = namedPrograms(c.program)
		row := rowIn(t, layerOn(t, c.on, letThrough()), c.program)
		switch {
		case row.Fix == nil:
			t.Errorf("%s on %s has no command: %q", c.program, c.on.os, row.Caveats)
		case row.Fix.Command != c.want:
			t.Errorf("%s\n got %s\nwant %s", c.program, row.Fix.Command, c.want)
		case row.Fix.Caveat == "":
			t.Errorf("%s: the command says nothing about what it reaches", c.program)
		}
	}
}

// TestACommandIsWithheldWithAReason: the row still says the program goes past
// the proxy, and says why nothing is offered for it.
//
// THE CANARY IS THE SAME PROGRAM ON A PLAIN MACHINE, which has a command.
func TestACommandIsWithheldWithAReason(t *testing.T) {
	account := func(change func(*Lens)) machine { return machine{account: accountWith(change)} }
	if row := rowIn(t, layerOn(t, account(nil), letThrough()), "curl"); row.Fix == nil {
		t.Fatalf("canary: a plain proxy gave no command: %q", row.Caveats)
	}
	plain := account(nil)
	plain.target = Target{Scheme: "http", Host: "api.example.com", Port: "80"}
	address := account(nil)
	address.target = Target{Scheme: "https", Host: "2001:db8::1", Port: "443"}
	oddPort := account(nil)
	oddPort.target = Target{Scheme: "https", Host: "api.example.com", Port: "8443;x"}
	held := account(nil)
	held.env = map[string]string{"JAVA_TOOL_OPTIONS": "-Xmx1g"}
	heldBeside := machine{env: map[string]string{"JAVA_TOOL_OPTIONS": "-Xmx1g", "HTTPS_PROXY": "http://" + variableProxy}}
	refused := ChallengeAnswer{Detail: "why", Unreached: UnreachedRefused}
	silent := ChallengeAnswer{Detail: "why", Unreached: UnreachedSilent}

	for _, c := range []struct {
		name, program string
		on            machine
		ask           ChallengeAsk
		why           string
	}{
		{"an http:// address", "curl", plain, letThrough(), onlyHTTPS},
		{"a proxy with a password", "curl", account(func(l *Lens) { l.Servers[0].CarriedCredentials = true }), letThrough(), withLogin},
		{"a proxy reached over TLS", "npm", account(func(l *Lens) { l.Servers[0].Scheme = "https" }), letThrough(), notPlainHTTP},
		{"a proxy at an IPv6 address", "curl", account(func(l *Lens) { l.Servers[0].Address = "[::1]:3128" }), letThrough(), unwritableProxy},
		{"a proxy whose name starts like an option", "curl", account(func(l *Lens) { l.Servers[0].Address = "-x.example:1" }), letThrough(), unwritableProxy},
		{"a server at an IPv6 address, for git", "git", address, letThrough(), unwritableProxy},
		{"a port of the server a shell reads more from, for git", "git", oddPort, letThrough(), unwritableProxy},
		{"node and settings it cannot be sent to", "node", account(nil), letThrough(), "so both have to be set"},
		{"options java already has, and the settings", "java", held, letThrough(), "add -Djava.net.useSystemProxies=true to it"},
		{"options java already has, and a variable", "java", heldBeside, letThrough(), "-Dhttps.proxyHost= and -Dhttps.proxyPort="},
		{"Windows PowerShell and a variable", "powershell", machine{env: map[string]string{"HTTPS_PROXY": "http://" + variableProxy}},
			letThrough(), "Settings, Network and internet, Proxy"},
		{"a proxy that asks who is there", "curl", account(nil), answeringProxy(nil, demanding()), "asks for credentials"},
		{"a proxy that refuses the connection", "curl", account(nil), answeringProxy(nil, refused), "could not reach the proxy"},
		{"a proxy that says nothing", "git", account(nil), answeringProxy(nil, silent), "could not reach the proxy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := rowIn(t, layerOn(t, c.on, c.ask), c.program)
			if row.GoesPast == nil {
				t.Fatalf("the program does not go past a proxy, so this case asks nothing: %+v", row)
			}
			if row.Fix != nil {
				t.Errorf("a command was offered: %s", row.Fix.Command)
			}
			if said := strings.Join(row.Caveats, "\n"); !strings.Contains(said, c.why) {
				t.Errorf("says %q, want %q in it", said, c.why)
			}
		})
	}
}

// TestNoSentenceBesideARowNamesTheProxy: --redact masks the addresses of a row
// and its command, and passes the sentences beside them through as our own
// words, so an address in one would leave the report as it is.
func TestNoSentenceBesideARowNamesTheProxy(t *testing.T) {
	for _, ask := range []ChallengeAsk{letThrough(), answeringProxy(nil, demanding()),
		answeringProxy(nil, ChallengeAnswer{Unreached: UnreachedRefused})} {
		for _, env := range []map[string]string{nil, {"HTTPS_PROXY": "http://" + variableProxy},
			{"JAVA_TOOL_OPTIONS": "-Xmx1g", "HTTPS_PROXY": "http://" + variableProxy}} {
			for _, finding := range layerOn(t, machine{account: accountWith(nil), env: env}, ask).Findings {
				if finding.ProgramRoute == nil {
					continue
				}
				for _, said := range finding.ProgramRoute.Caveats {
					if strings.Contains(said, ".example") {
						t.Errorf("%s: a note names a host: %s", finding.ProgramRoute.Program, said)
					}
				}
			}
		}
	}
}
