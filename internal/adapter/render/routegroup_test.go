package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// passing is a program that goes past the proxy of this machine, as L2 writes
// its row.
func passing(program, command string) report.Finding {
	row := report.ProgramRoute{
		Program: program, Path: "/usr/bin/" + program, Route: report.RouteDirect, DecidedBy: report.DecidedByNothing,
		GoesPast: &report.PassedProxy{NamedBy: report.DecidedBySystemSettings,
			Server: report.ProxyServer{Address: "proxy.example:8080"}},
	}
	if command != "" {
		row.Fix = &report.Fix{Command: command, Placeholders: []string{}, Caveat: "it reaches every address"}
	}
	return report.Finding{Kind: report.FindingProgramRoute, Source: report.SourceDerived,
		Summary: report.ProgramRouteSaid([]string{program}, row), ProgramRoute: &row}
}

// TestProgramsThatGoTheSameWayAreOneLineOnEveryPage: on the three pages for
// people, wherever the rows stand, and each program is still a row of its own in
// the document for programs.
//
// THE CANARY IS git BETWEEN THEM, whose command is its own: joined with the
// others it would lose the one line a person can run for it.
func TestProgramsThatGoTheSameWayAreOneLineOnEveryPage(t *testing.T) {
	const (
		forAll  = "setx HTTPS_PROXY http://proxy.example:8080"
		forGit  = "git config --global http.proxy http://proxy.example:8080"
		joined  = "curl, python and pip go straight to the server"
		alone   = "git goes straight to the server"
		apart   = "python goes straight to the server"
		variety = 4
	)
	r := parityReport(passing("curl", forAll))
	r.Layers[0].Findings = append(r.Layers[0].Findings, passing("git", forGit), passing("python", forAll), passing("pip", forAll))

	terminal, markdown, page := pagesFor(t, r)
	for name, printed := range map[string]string{"terminal": terminal, "markdown": markdown, "html": page} {
		printed = strings.Join(strings.Fields(printed), " ")
		if !strings.Contains(printed, joined) || !strings.Contains(printed, alone) || strings.Contains(printed, apart) {
			t.Errorf("%s does not join the three and keep git apart:\n%s", name, printed)
		}
		if strings.Count(printed, forAll) != 1 || strings.Count(printed, forGit) != 1 {
			t.Errorf("%s does not print each command once:\n%s", name, printed)
		}
	}

	document, err := Encode(r)
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}
	if rows := strings.Count(string(document), `"program": `); rows != variety {
		t.Errorf("the document has %d program rows, want %d", rows, variety)
	}
	if err := ValidateDocument(document); err != nil {
		t.Errorf("the document does not match its schema: %v", err)
	}
}

// TestALineOfProgramsStandsWhereTheFirstOfThemStood, and the rows of the report
// itself are left as they were: the renderer may be handed one report twice.
func TestALineOfProgramsStandsWhereTheFirstOfThemStood(t *testing.T) {
	findings := []report.Finding{passing("curl", ""), bodyFixtures[report.FindingProxyStack], passing("pip", "")}
	rows := joinRoutes(findings)
	if len(rows) != 2 || !strings.HasPrefix(rows[0].Summary, "curl and pip go ") || rows[1].ProxyStack == nil {
		t.Errorf("the rows came out as %q", summariesOf(rows))
	}
	if want := []string{passing("curl", "").Summary, bodyFixtures[report.FindingProxyStack].Summary, passing("pip", "").Summary}; !slices.Equal(summariesOf(findings), want) {
		t.Errorf("joining changed the report it was given: %q", summariesOf(findings))
	}
}

func summariesOf(findings []report.Finding) []string {
	said := make([]string, len(findings))
	for i, f := range findings {
		said[i] = f.Summary
	}
	return said
}

// TestEveryShapeOfAProgramRowSurvivesTheDocument: written to JSON and read back,
// a row says what it said, on each of the three routes.
func TestEveryShapeOfAProgramRowSurvivesTheDocument(t *testing.T) {
	proxy := report.ProxyServer{Scheme: "http", Address: "proxy.example:8080"}
	for _, row := range []report.ProgramRoute{
		*bodyFixtures[report.FindingProgramRoute].ProgramRoute,
		{Program: "npm", Path: "/usr/bin/npm", Route: report.RouteProxy, DecidedBy: report.DecidedByOwnSettings,
			Setting: "https-proxy", SettingFile: "/home/jdoe/.npmrc", Proxy: &proxy, Caveats: []string{}},
		{Program: "node", Path: "/usr/bin/node", Route: report.RouteDirect, DecidedBy: report.DecidedByNothing, Caveats: []string{},
			GoesPast: &report.PassedProxy{NamedBy: report.DecidedByEnvironment, Variable: "HTTPS_PROXY", Server: proxy}},
		{Program: "java", Path: "/usr/bin/java", Route: report.RouteUndetermined, Detail: "nobody said", Caveats: []string{}},
	} {
		was := report.Finding{Kind: report.FindingProgramRoute, Source: report.SourceDerived, ProgramRoute: &row,
			Summary: report.ProgramRouteSaid([]string{row.Program}, row)}
		run, err := Decode(savedDocuments(t)["example-com.json"])
		if err != nil {
			t.Fatalf("the saved report: %v", err)
		}
		at := slices.IndexFunc(run.Layers, func(l report.LayerResult) bool { return l.ID == layer.Proxy })
		run.Layers[at].Findings = []report.Finding{was}
		document, err := Encode(run)
		if err != nil {
			t.Fatalf("%s: %v", row.Program, err)
		}
		if err := ValidateDocument(document); err != nil {
			t.Errorf("%s: the document does not match its schema: %v", row.Program, err)
		}
		read, err := Decode(document)
		if err != nil {
			t.Fatalf("%s: %v", row.Program, err)
		}
		again := read.Layers[at].Findings[0]
		if again.Summary != was.Summary || again.ProgramRoute.Path != row.Path || !report.SaysTheSameRoute(*again.ProgramRoute, row) {
			t.Errorf("%s came back as %+v", row.Program, *again.ProgramRoute)
		}
	}
}
