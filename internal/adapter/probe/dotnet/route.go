package dotnet

import (
	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// Programs is the two PowerShells a typed command starts, for the rows that say
// where a program connects - ADR191.
//
// THEY HAVE NO PROXY SETTING OF THEIR OWN, so nothing is read beside PATH, and
// how each of them looks for one is its habit in internal/core/proxy. dotnet is
// left out: which proxy a .NET program uses is up to that program, and only the
// two PowerShells were measured, by probe S51.
//
// WINDOWS ONLY, like the rows about trust.
func Programs(source file.Source, resolve file.Resolve, alias file.AppAlias, pathDirs []string, platform string) []proxy.Program {
	if platform != "windows" {
		return nil
	}
	var programs []proxy.Program
	for _, shell := range []struct {
		name, file string
		habit      proxy.Habit
	}{
		{"pwsh", "pwsh.exe", proxy.HabitPowerShell},
		{"powershell", "powershell.exe", proxy.HabitWindowsPowerShell},
	} {
		if paths := found(source, resolve, alias, pathDirs, shell.file); len(paths) > 0 {
			programs = append(programs, proxy.Program{Name: shell.name, Path: paths[0], Habit: shell.habit})
		}
	}
	return programs
}
