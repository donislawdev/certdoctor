package node

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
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

// npmRun is what the npm rows of one run are written from.
type npmRun struct {
	ctx     context.Context
	ports   probe.Ports
	env     Environment
	reading npmReading
	chain   [][]byte
	now     time.Time
	// nodes are the node rows of the same run, which an npm row points at.
	nodes []report.TrustStore
}

// npmLauncher is one npm on PATH: the file a typed command runs, the npm
// package it starts and the node it starts it on.
type npmLauncher struct {
	path, npmDir, node string
	// why says which of them is not known, and is empty when all three are.
	why string
}

// key is what two launchers starting the same npm on the same node share.
func (l npmLauncher) key(resolve func(string) (string, error)) string {
	if l.why != "" {
		return "\x00" + probe.IdentityKey(resolve, l.path)
	}
	return probe.IdentityKey(resolve, l.npmDir) + "\x00" + probe.IdentityKey(resolve, l.node)
}

// rows is one row for every npm package and node a launcher on PATH starts.
// Two launchers starting the same npm on the same node are one answer, written
// under the one PATH reaches first - measured on the owner's machine
// 2026-12-15, where the npm.cmd Node's installer wrote and the one npm wrote
// for itself both start npm 12.2.3 on the same node.exe.
func (r npmRun) rows(pathDirs []string) []report.TrustStore {
	var rows []report.TrustStore
	seen := map[string]bool{}
	for _, launcher := range r.launchers(pathDirs) {
		key := launcher.key(r.ports.Resolve)
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, r.rowFor(launcher))
	}
	return rows
}

// launchers walks PATH for npm the way a typed command looks for it: on
// Windows npm.exe and npm.cmd, the order cmd.exe tries them in, elsewhere npm.
// npm.ps1, which PowerShell runs in place of npm.cmd, does what npm.cmd beside
// it does in both scripts this program reads.
func (r npmRun) launchers(pathDirs []string) []npmLauncher {
	names := []string{"npm"}
	if r.env.Platform == "windows" {
		names = []string{"npm.exe", "npm.cmd"}
	}
	var found []npmLauncher
	for _, path := range probe.Binaries(r.ports.Source, r.ports.Resolve, pathDirs, names...) {
		found = append(found, r.launcherAt(path, pathDirs))
	}
	return found
}

func (r npmRun) launcherAt(path string, pathDirs []string) npmLauncher {
	switch {
	case r.env.Platform != "windows":
		return r.unixLauncher(path, pathDirs)
	case strings.EqualFold(filepath.Ext(path), ".exe"):
		return npmLauncher{path: path, why: path + " is a program rather than one of the scripts Node's installer " +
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
func (r npmRun) windowsLauncher(path string, pathDirs []string) npmLauncher {
	dir := filepath.Dir(path)
	l := npmLauncher{path: path, npmDir: filepath.Join(dir, "node_modules", "npm"), node: r.nodeFor(dir, pathDirs)}
	text, err := readText(r.ports.Source, path)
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

// nodeFor is the node a launcher in dir starts: node.exe beside it when it is
// there, and otherwise the first node on PATH. cmd.exe looks in the directory
// it was started in before PATH, which this program does not follow - the
// descriptor says so.
func (r npmRun) nodeFor(dir string, pathDirs []string) string {
	if beside := filepath.Join(dir, "node.exe"); probe.Readable(r.ports.Source, beside) {
		return beside
	}
	return r.firstNode(pathDirs)
}

func (r npmRun) firstNode(pathDirs []string) string {
	name := "node"
	if r.env.Platform == "windows" {
		name = "node.exe"
	}
	if hits := probe.OnPath(r.ports.Source, pathDirs, name); len(hits) > 0 {
		return hits[0].Path
	}
	return ""
}

// redispatched follows the step Node's installer's npm.cmd takes before it
// starts npm: the npm beside it prints its global prefix - bin/npm-prefix.js
// of npm 12.2.3 loads npm's configuration with no arguments and prints
// config.globalPrefix, the prefix after every place is read - and the npm
// installed under that prefix starts when it is there.
func (r npmRun) redispatched(l npmLauncher) npmLauncher {
	if l.node == "" {
		return l
	}
	if why := npmVersionWhy(r.reading, l.npmDir); why != "" {
		l.why = why
		return l
	}
	layers, why := r.reading.npmLayers(l.npmDir, l.node)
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
		l.npmDir = installed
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
func (r npmRun) unixLauncher(path string, pathDirs []string) npmLauncher {
	l := npmLauncher{path: path}
	script := probe.Resolved(r.ports.Resolve, path)
	bin := filepath.Dir(script)
	if filepath.Base(script) != "npm-cli.js" || filepath.Base(bin) != "bin" {
		l.why = path + " does not lead to bin/npm-cli.js in an npm package, the one shape of npm on PATH this " +
			"program reads"
		return l
	}
	l.npmDir = filepath.Dir(bin)
	l.node, l.why = r.interpreterOf(script, pathDirs)
	return l
}

// interpreterOf is the node the first line of npm-cli.js names: through env,
// the first node on PATH, or a path of its own ending in node. Any other
// interpreter is not node, and npm is not known to run under it.
func (r npmRun) interpreterOf(script string, pathDirs []string) (string, string) {
	text, err := readText(r.ports.Source, script)
	if err != nil {
		return "", fmt.Sprintf("%s could not be read (%v), so which node runs npm is not known", script, err)
	}
	line, _, _ := strings.Cut(text, "\n")
	words := strings.Fields(strings.TrimPrefix(line, "#!"))
	switch {
	case !strings.HasPrefix(line, "#!"):
	case len(words) == 2 && words[0] == "/usr/bin/env" && words[1] == "node":
		return r.firstNode(pathDirs), ""
	case len(words) == 1 && strings.HasPrefix(words[0], "/") && strings.HasSuffix(words[0], "/node"):
		return words[0], ""
	}
	return "", "the first line of " + script + " does not name node in a way this program follows"
}

// npmVersionWhy says why the npm package in npmDir is not one this program
// reads, or returns the empty string. npm 8 is the oldest release probe S43
// found reading its configuration as this program does - npm 6.14.18 differed
// in four cases of thirty-seven.
func npmVersionWhy(reading npmReading, npmDir string) string {
	path := filepath.Join(npmDir, "package.json")
	text, err := readText(reading.source, path)
	if err != nil {
		return fmt.Sprintf("%s could not be read (%v), so which npm this is is not known", path, err)
	}
	var pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal([]byte(text), &pkg) != nil || pkg.Name != "npm" {
		return path + " does not describe the npm package"
	}
	majorText, _, _ := strings.Cut(pkg.Version, ".")
	major, err := strconv.Atoi(majorText)
	switch {
	case err != nil:
		return fmt.Sprintf("npm %q gives a version this program cannot read", pkg.Version)
	case major < 8:
		return fmt.Sprintf("npm %s is older than 8, the oldest release whose configuration this program was "+
			"measured reading", pkg.Version)
	}
	return ""
}
