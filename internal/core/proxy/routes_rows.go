package proxy

import (
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// programFindings is one row for each program on PATH: which way it goes to the
// target, what decides that, and the command where it goes past a proxy.
//
// THE PROGRAMS ARE ASKED HERE AND NOT IN Read, because a route rests on what the
// scripts answered, and those answers arrive with Ask.
//
// THEIR SOURCE IS "derived". Nothing here watched a program connect: the route
// is worked out from what is written on this machine and from what probe S51
// measured these programs to do with it.
func programFindings(in Input, reading Reading, scripts []script) []report.Finding {
	if in.Programs == nil {
		return nil
	}
	around := surroundings{
		installed: in.Programs(),
		target:    in.Target,
		lenses:    reading.lenses,
		scripts:   scripts,
		discovery: reading.discovery,
	}
	rows := make([]report.Finding, 0, len(around.installed.Programs))
	for _, program := range around.installed.Programs {
		row := around.repair(program, around.routeOf(program))
		rows = append(rows, report.Finding{
			Kind:         report.FindingProgramRoute,
			Summary:      report.ProgramRouteSaid([]string{program.Name}, row),
			Source:       report.SourceDerived,
			ProgramRoute: &row,
		})
	}
	return rows
}

// warnOfPassing adds to the layer's answer which programs go past a proxy this
// machine names for the target, and turns a pass into a warning over them.
//
// THE PLACES AGREEING IS NOT THE ANSWER A PERSON CAME FOR. They all name one
// proxy, this layer used to pass, and git went on failing because it reads none
// of them - ADR191.
//
// ONLY AN ANSWER IS ADDED TO. A layer that could not tell which proxy applies
// has a gap to report first, and the rows say the rest.
func warnOfPassing(result Result, rows []report.Finding) Result {
	if result.Status != status.Pass && result.Status != status.Warn {
		return result
	}
	var past []string
	for _, row := range rows {
		if row.ProgramRoute.GoesPast != nil {
			past = append(past, row.ProgramRoute.Program)
		}
	}
	if len(past) == 0 {
		return result
	}
	result.Status = status.Warn
	result.Detail += fmt.Sprintf(" - and of the %d program(s) found here, these connect to the server without the proxy "+
		"this machine names for it: %s", len(rows), strings.Join(past, ", "))
	return result
}
