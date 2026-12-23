package node

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file writes the npm rows - ADR173, decided by the owner 2026-12-15.
//
// AN npm GIVEN NO LIST OF ITS OWN TRUSTS ITS NODE'S, so its row points at the
// row of the node it runs on and takes that row's answer. GIVEN ONE - ca, or the
// file cafile names - IT TRUSTS THAT LIST ALONE: npm hands it to every
// connection as Node's ca option, which replaces the roots Node would trust,
// NODE_EXTRA_CA_CERTS and NODE_USE_SYSTEM_CA included. Measured with probe S43
// on 2026-12-15, npm 8.19.4, 10.8.2, 11.21.3 and 12.2.3: a root in
// NODE_EXTRA_CA_CERTS was trusted with nothing set and not beside a cafile
// naming another root, and NODE_TLS_REJECT_UNAUTHORIZED=0 changed nothing,
// because npm asks for the check on every connection. Read beside it in
// npm-registry-fetch 20.0.2, which passes ca and strictSSL and nothing else
// about trust.

// launchers walks PATH for npm the way a typed command looks for it: on
// Windows npm.exe and npm.cmd, the order cmd.exe tries them in, elsewhere npm.
// npm.ps1, which PowerShell runs in place of npm.cmd, does what npm.cmd beside
// it does in both scripts this program reads.
func (r managerRun) launchers(pathDirs []string) []launcher {
	names := []string{"npm"}
	if r.env.Platform == "windows" {
		names = []string{"npm.exe", "npm.cmd"}
	}
	var found []launcher
	for _, path := range probe.Binaries(r.ports.Source, r.ports.Resolve, pathDirs, names...) {
		found = append(found, r.launcherAt(path, pathDirs))
	}
	return found
}

func (r managerRun) launcherAt(path string, pathDirs []string) launcher {
	switch {
	case r.env.Platform != "windows":
		return r.unixLauncher(path, pathDirs)
	case strings.EqualFold(filepath.Ext(path), ".exe"):
		return launcher{path: path, why: path + " is a program rather than one of the scripts Node's installer " +
			"and npm write, so which npm it starts, and on which node, is not known here"}
	}
	return r.windowsLauncher(path, pathDirs)
}

// The lines that tell the two npm.cmd scripts apart, each in the form npm
// writes it. Node's installer ships bin/npm.cmd of npm - read 2026-12-15 at
// https://github.com/npm/cli/blob/v12.2.3/bin/npm.cmd and at v8.19.4, where the
// prefix comes from "npm prefix -g" rather than npm-prefix.js - and cmd-shim
// writes the other when npm installs itself - lib/index.js of cmd-shim, read
// the same day at https://github.com/npm/cmd-shim, v9.0.2 its latest tag. Both
// were read on the owner's machine the same day.
const (
	installerNode   = `SET "NODE_EXE=%~dp0\node.exe"`
	installerCLI    = `SET "NPM_CLI_JS=%~dp0\node_modules\npm\bin\npm-cli.js"`
	installerPrefix = `SET "NPM_PREFIX_NPM_CLI_JS=%%F\node_modules\npm\bin\npm-cli.js"`
	shimNode        = `IF EXIST "%dp0%\node.exe" (`
	shimCLI         = `"%dp0%\node_modules\npm\bin\npm-cli.js" %*`
)

// windowsLauncher reads one npm.cmd. Both scripts run node.exe from their own
// directory when it is there, and otherwise whichever node cmd.exe finds.
// Node's installer's asks the npm beside it for the global prefix and starts
// the npm installed there when there is one, and cmd-shim's starts the npm
// beside it.
func (r managerRun) windowsLauncher(path string, pathDirs []string) launcher {
	dir := filepath.Dir(path)
	l := launcher{path: path, dir: filepath.Join(dir, "node_modules", "npm"), node: r.nodeFor(dir, pathDirs)}
	text, err := probe.ReadText(r.ports.Source, path)
	switch {
	case err != nil:
		l.why = fmt.Sprintf("%s could not be read (%v), so which npm it starts is not known", path, err)
	case strings.Contains(text, installerNode) && strings.Contains(text, installerCLI) &&
		strings.Contains(text, installerPrefix):
		return r.redispatched(l)
	case !strings.Contains(text, shimNode) || !strings.Contains(text, shimCLI):
		l.why = path + " is not one of the two npm.cmd scripts this program reads - the one Node's installer " +
			"writes and the one npm writes when it installs itself"
	}
	return l
}

// redispatched follows the step Node's installer's npm.cmd takes before it
// starts npm: the npm beside it prints its global prefix - bin/npm-prefix.js
// of npm 12.2.3 loads npm's configuration with no arguments and prints
// config.globalPrefix, the prefix after every place is read - and the npm
// installed under that prefix starts when it is there.
func (r managerRun) redispatched(l launcher) launcher {
	if l.node == "" {
		return l
	}
	if why := npmVersionWhy(r.reading, l.dir); why != "" {
		l.why = why
		return l
	}
	layers, why := r.reading.npmLayers(l.dir, l.node)
	prefix := ""
	if why == "" {
		prefix, why = r.reading.pathFrom("prefix", highestFirst(layers)...)
	}
	if why != "" {
		l.why = "which npm " + l.path + " starts depends on npm's prefix - " + why
		return l
	}
	installed := filepath.Join(prefix, "node_modules", "npm")
	if probe.Readable(r.ports.Source, filepath.Join(installed, "bin", "npm-cli.js")) {
		l.dir = installed
	}
	return l
}

// unixLauncher follows one npm on PATH elsewhere: a link to bin/npm-cli.js in
// npm's package, run by the interpreter its first line names. Measured
// 2026-12-15 in three places, each starting with #!/usr/bin/env node: the
// node:26 image, /usr/local/bin/npm to /usr/local/lib/node_modules/npm, the
// Alpine 3.23 package, /usr/bin/npm to /usr/lib/node_modules/npm, and the
// Debian 13 package, /usr/bin/npm to /usr/share/nodejs/npm - the last two with
// an npmrc inside npm naming /etc/npmrc and the prefix /usr/local.
func (r managerRun) unixLauncher(path string, pathDirs []string) launcher {
	l := launcher{path: path}
	script := probe.Resolved(r.ports.Resolve, path)
	bin := filepath.Dir(script)
	if filepath.Base(script) != "npm-cli.js" || filepath.Base(bin) != "bin" {
		l.why = path + " does not lead to bin/npm-cli.js in an npm package, the one shape of npm on PATH this " +
			"program reads"
		return l
	}
	l.dir = filepath.Dir(bin)
	l.node, l.why = r.interpreterOf(script, pathDirs)
	return l
}

// npmVersionWhy says why the npm package in dir is not one this program reads,
// or returns the empty string. npm 8 is the oldest release probe S43 found
// reading its configuration as this program does - npm 6.14.18 differed in four
// cases of thirty-seven.
func npmVersionWhy(reading configReading, dir string) string {
	pkg, why, err := packageAt(reading, dir)
	switch {
	case err != nil:
		return fmt.Sprintf("%s could not be read (%v), so which npm this is is not known",
			filepath.Join(dir, "package.json"), err)
	case pkg.Name != "npm":
		return filepath.Join(dir, "package.json") + " does not describe the npm package"
	case why != "":
		return why
	case pkg.major < 8:
		return fmt.Sprintf("npm %s is older than 8, the oldest release whose configuration this program was "+
			"measured reading", pkg.Version)
	}
	return ""
}
