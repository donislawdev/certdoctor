package main

import (
	"os"
	"runtime"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/carrier"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/curl"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/dotnet"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/git"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/java"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/node"
	"github.com/donislawdev/certdoctor/internal/adapter/probe/python"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// livePrograms finds the programs on PATH and reads what their own settings say
// about a proxy for the target, for L2's rows about them - ADR191.
//
// IT READS THROUGH THE SAME GUARDED PORTS AND LIMIT AS THE TRUST PROBES, and it
// starts nothing: which proxy a program is told to use is written in files and
// variables. The order here is the order of the rows.
func livePrograms(target probe.Target) proxy.Installed {
	source, resolvePath := file.Live()
	guarded := file.Guarded(source, resolvePath, caBundleLimit, nil)
	alias := file.GuardedAppAlias(file.LiveAppAlias(), resolvePath, nil)
	paths, variables := pathDirectories(), os.Environ()
	nodeEnv := liveNodeEnvironment(target)

	programs := git.Programs(guarded, paths, git.EnvironmentFrom(os.LookupEnv, runtime.GOOS), target)
	programs = append(programs, curl.Programs(guarded, paths,
		curl.EnvironmentFrom(os.Getenv, runtime.GOOS, accountHome()))...)
	programs = append(programs, node.Programs(probe.Ports{Source: guarded, Resolve: resolvePath}, paths, nodeEnv)...)
	programs = append(programs, python.Programs(guarded, resolvePath, alias, paths,
		python.Machine{Platform: runtime.GOOS, Lookup: os.LookupEnv})...)
	programs = append(programs, carrier.Programs(liveCarrierDisk(guarded, resolvePath), paths,
		carrier.Environment{Platform: runtime.GOOS, Variables: variables}, target)...)
	programs = append(programs, java.Programs(guarded, resolvePath, paths, runtime.GOOS, os.LookupEnv, target)...)
	programs = append(programs, dotnet.Programs(guarded, resolvePath, alias, paths, runtime.GOOS)...)
	return proxy.Installed{OS: runtime.GOOS, Lookup: os.LookupEnv, Names: namesOf(variables), Programs: programs}
}

// liveNodeEnvironment is what the readers of node, npm, yarn and pnpm know about
// this machine, for both of the layers that ask them.
func liveNodeEnvironment(target probe.Target) node.Environment {
	env := node.EnvironmentFrom(os.LookupEnv, runtime.GOOS)
	env.Variables, env.Root, env.Target = os.Environ(), os.Getuid() == 0, target
	return env
}

// liveCarrierDisk is how the readers of the Azure CLI, gcloud, Conda and the AWS
// CLI read this machine, for both of the layers that ask them.
func liveCarrierDisk(guarded file.Source, resolvePath file.Resolve) carrier.Disk {
	return carrier.Disk{Source: guarded, Resolve: resolvePath,
		Files:       file.GuardedList(file.LiveFiles(), resolvePath, nil),
		Directories: file.GuardedList(file.LiveList(), resolvePath, nil)}
}

// namesOf are the names of these variables. Windows keeps the current directory
// of each drive under names that begin with "=", which no program reads.
func namesOf(variables []string) []string {
	names := make([]string, 0, len(variables))
	for _, held := range variables {
		if name, _, _ := strings.Cut(held, "="); name != "" {
			names = append(names, name)
		}
	}
	return names
}
