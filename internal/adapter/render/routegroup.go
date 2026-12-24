package render

import "github.com/donislawdev/certdoctor/internal/core/report"

// rowsForPeople is a layer's findings the way the three pages for people print
// them: the variables nobody set apart, the programs that go the same way on one
// line, and the trust stores that say the same under one heading.
func rowsForPeople(findings []report.Finding) (entries []entry, notSet []string) {
	rows, notSet := splitNotSet(findings)
	return groupStores(joinRoutes(rows)), notSet
}

// joinRoutes puts the programs that go to the target the same way, for the same
// reason, on one line - ADR191.
//
// THE LINE STANDS WHERE THE FIRST OF THEM STOOD, and later ones join it from
// wherever they are, unlike the trust stores, whose neighbours only are
// gathered. These rows are one list in the order the programs were found, with
// nothing between them a reader follows, and curl and Python saying one thing
// around a git that says another would print it twice.
//
// The machine readable document keeps one entry for each program.
func joinRoutes(findings []report.Finding) []report.Finding {
	rows := make([]report.Finding, 0, len(findings))
	programs := map[int][]string{}
	for _, finding := range findings {
		if finding.ProgramRoute == nil {
			rows = append(rows, finding)
			continue
		}
		at := sameRouteIn(rows, finding)
		if at < 0 {
			at = len(rows)
			rows = append(rows, finding)
		}
		programs[at] = append(programs[at], finding.ProgramRoute.Program)
	}
	for at, names := range programs {
		if len(names) > 1 {
			rows[at].Summary = report.ProgramRouteSaid(names, *rows[at].ProgramRoute)
		}
	}
	return rows
}

// sameRouteIn is where among rows the line this program belongs on stands, or
// less than zero when it has none yet.
func sameRouteIn(rows []report.Finding, finding report.Finding) int {
	for at, row := range rows {
		if row.ProgramRoute != nil && row.Source == finding.Source &&
			report.SaysTheSameRoute(*row.ProgramRoute, *finding.ProgramRoute) {
			return at
		}
	}
	return -1
}

// programRouteValue is the proxy a program's row is about: the one it goes
// through, or the one it goes past.
//
// THE ADDRESS IS HERE AND NOT IN THE SUMMARY, for the masking rule
// proxyStackValue states. THE PATH OF THE PROGRAM IS NOT PRINTED: the trust
// matrix below prints it for the same program, and here it would keep apart the
// lines this page joins. It is in the machine readable document.
func programRouteValue(route report.ProgramRoute) string {
	switch {
	case route.Proxy != nil:
		return route.Proxy.Address
	case route.GoesPast != nil:
		return route.GoesPast.Server.Address
	}
	return ""
}
