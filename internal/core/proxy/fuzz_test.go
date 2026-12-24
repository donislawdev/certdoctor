package proxy

import (
	"regexp"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// FuzzAListOfServersHoldsAddressesAndNoCredentials reads the proxy list Windows
// keeps, and the same grammar wherever a script or a variable uses it.
//
// What it holds is inviolable rule 17 at the place the text is read: whatever
// stood before an "@" is cut off here, so no later step can print it.
func FuzzAListOfServersHoldsAddressesAndNoCredentials(f *testing.F) {
	for _, seed := range []string{
		"proxy.corp.example:8080", "http=http://p.example:80;https=q.example:443",
		"http://user:pass@p.example:8080/path?a=b", "socks=[::1]:1080 other.example",
		"http=", "=", "://", "@", "a@b@c:1", "https=//@/", "\t;\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, list string) {
		for _, s := range ParseServerList(list) {
			if s.Address == "" || strings.ContainsAny(s.Address, "@/?#; \t\r\n") {
				t.Fatalf("%q holds the address %q", list, s.Address)
			}
		}
	})
}

// FuzzWhatMacOSSaysAboutProxies reads the text of "scutil --proxy" and builds
// from it what the report says about the system's proxy. Whatever comes out was
// on one line of what went in.
func FuzzWhatMacOSSaysAboutProxies(f *testing.F) {
	for _, seed := range []string{
		"<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n",
		"<dictionary> {\n  HTTPSEnable : 1\n  HTTPSPort : 8080\n  HTTPSProxy : p.example\n  ProxyAutoConfigEnable : 1\n}\n",
		"}\n}\n<array> {", "a : {\n b : <array> {\n", ":", "{", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		out := ParseSCUtil(text)
		for key, value := range out.Scalars {
			requireOneTrimmedLine(t, text, key)
			requireOneTrimmedLine(t, text, value)
		}
		for key, values := range out.Arrays {
			requireOneTrimmedLine(t, text, key)
			for _, value := range values {
				requireOneTrimmedLine(t, text, value)
			}
		}
		_ = LensFromSCUtil(out)
	})
}

func requireOneTrimmedLine(t *testing.T, text, value string) {
	t.Helper()
	if value != strings.TrimSpace(value) || strings.Contains(value, "\n") || !strings.Contains(text, value) {
		t.Fatalf("%q was read out of %q", value, text)
	}
}

// commandLetters is what a command of this layer may be made of. Quotes stand
// only around the value of one variable, which commandFor writes itself.
var commandLetters = regexp.MustCompile(`^[A-Za-z0-9 ._:/=-]+("[A-Za-z0-9 ._:/=-]+")?$`)

// FuzzEveryRowAboutAProgramIsWhole hands the layer whatever a variable, a list
// of exceptions and the settings of an account can hold, and asks of the row of
// every program what a reader takes for granted: it is a row the report allows,
// no name or password is in it, and its command holds nothing a shell reads as
// anything but itself.
func FuzzEveryRowAboutAProgramIsWhole(f *testing.F) {
	f.Add("https", "api.example.com", "http://p.example:8080", ".example.com", "p.example:3128", "*.example.com;<local>")
	f.Add("http", "2001:db8::1", "http://user:secret@p.example", "*", "http=a:1;https=b:2", "10.*;[ab]")
	f.Add("https", "x", "socks5://p:1", "2001:db8::/32", "socks=s:1080", "api+")
	f.Add("https", "$(id)", "http://`id`:1", ",,", "a&calc:1", ";;")
	f.Fuzz(func(t *testing.T, scheme, host, variable, noProxy, servers, bypass string) {
		env := map[string]string{"HTTPS_PROXY": variable, "NO_PROXY": noProxy}
		account := Lens{Stack: StackWinINET, Source: "test", Read: true, Servers: ParseServerList(servers), Bypass: bypass}
		for _, kept := range []map[string]string{env, {"NO_PROXY": noProxy}, nil} {
			around := surroundings{
				installed: installedOn(machine{os: "windows", env: kept, programs: everyProgram()}),
				target:    Target{Scheme: scheme, Host: host, Port: "443"},
				lenses:    []Lens{account},
			}
			for _, program := range around.installed.Programs {
				requireAWholeRow(t, program, around.repair(program, around.routeOf(program)))
			}
		}
	})
}

func requireAWholeRow(t *testing.T, program Program, row report.ProgramRoute) {
	t.Helper()
	finding := report.Finding{Kind: report.FindingProgramRoute, Source: report.SourceDerived, ProgramRoute: &row,
		Summary: report.ProgramRouteSaid([]string{program.Name}, row)}
	if broken := finding.Breach(); broken != "" {
		t.Fatalf("%s: %s", program.Name, broken)
	}
	for _, server := range []*report.ProxyServer{row.Proxy, passed(row)} {
		if server != nil && strings.Contains(server.Address, "@") {
			t.Fatalf("%s: the proxy is named with what stood before the @: %q", program.Name, server.Address)
		}
	}
	if row.Fix != nil && !commandLetters.MatchString(row.Fix.Command) {
		t.Fatalf("%s: a command holds more than names and numbers: %q", program.Name, row.Fix.Command)
	}
}

func passed(row report.ProgramRoute) *report.ProxyServer {
	if row.GoesPast == nil {
		return nil
	}
	return &row.GoesPast.Server
}
