package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// cmdShim is the launcher npm writes on Windows for a global package - cmd-shim,
// read off yarn.cmd and pnpm.cmd of a real prefix on 2026-12-21, line ends and
// all.
func cmdShim(target string) string {
	return crlf(`@ECHO off
GOTO start
:find_dp0
SET dp0=%~dp0
EXIT /b
:start
SETLOCAL
CALL :find_dp0

IF EXIST "%dp0%\node.exe" (
  SET "_prog=%dp0%\node.exe"
) ELSE (
  SET "_prog=node"
  SET PATHEXT=%PATHEXT:;.JS;=;%
)

endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & set PATHEXT=%PATHEXT:;.JS;=;% & "%_prog%"  "%dp0%\` + target + `" %*
`)
}

// cmdNative is what it writes for a program that needs nothing to run it, read
// off pnpm.cmd of pnpm 12.30.1 the same day.
func cmdNative(target string) string {
	return crlf(`@ECHO off
GOTO start
:find_dp0
SET dp0=%~dp0
EXIT /b
:start
SETLOCAL
CALL :find_dp0
"%dp0%\` + target + `"   %*
`)
}

// cmdCorepack is the shim Corepack 0.37.0 carries for Node's directory, written
// by @zkochan/cmd-shim, which pnpm writes a global package's launcher with too.
func cmdCorepack(target string) string {
	return crlf(`@SETLOCAL
@IF EXIST "%~dp0\node.exe" (
  "%~dp0\node.exe"  "%~dp0\` + target + `" %*
) ELSE (
  @SET PATHEXT=%PATHEXT:;.JS;=;%
  node  "%~dp0\` + target + `" %*
)
`)
}

func crlf(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }

// The same launchers for a shell: bin/yarn of yarn 1.22.22, and the other half
// of Corepack's shims.
const (
	shYarn = `#!/bin/sh
argv0=$(echo "$0" | sed -e 's,\\,/,g')
basedir=$(dirname "$(readlink "$0" || echo "$argv0")")

command_exists() {
  command -v "$1" >/dev/null 2>&1;
}

if command_exists node; then
  if [ "$YARN_FORCE_WINPTY" = 1 ] || command_exists winpty && test -t 1; then
    winpty node "$basedir/yarn.js" "$@"
  else
    exec node "$basedir/yarn.js" "$@"
  fi
  ret=$?
elif command_exists nodejs; then
  exec nodejs "$basedir/yarn.js" "$@"
  ret=$?
fi
`
	shCorepack = `#!/bin/sh
basedir=$(dirname "$(echo "$0" | sed -e 's,\\,/,g')")

if [ -x "$basedir/node" ]; then
  exec "$basedir/node"  "$basedir/../dist/yarn.js" "$@"
else
  exec node  "$basedir/../dist/yarn.js" "$@"
fi
`
)

// starterCase is one yarn on PATH and what it is read as starting: a package and
// the node it runs on, or why that is not known.
type starterCase struct {
	name string
	// launcher is the file on PATH, and files are the rest of the machine.
	launcher string
	files    map[string]string
	links    map[string]string
	flaky    string
	pkg      string
	node     string
	says     string
}

var (
	yarnCmd   = filepath.Join(roaming, "yarn.cmd")
	yarnIn    = filepath.Join(roaming, "node_modules", "yarn", "package.json")
	beside    = filepath.Join(roaming, "node.exe")
	unixYarn  = p("/opt/bin/yarn")
	unixIn    = p("/opt/lib/yarn/package.json")
	unixBin   = p("/opt/lib/yarn/bin/yarn")
	corepack  = p("/opt/corepack/shims/yarn")
	corepacks = p("/opt/corepack/package.json")
)

var windowsStarters = []starterCase{
	{name: "npm's launcher", launcher: yarnCmd, pkg: "yarn 1.22.22", node: windowsNode,
		files: map[string]string{yarnCmd: cmdShim(`node_modules\yarn\bin\yarn.js`), yarnIn: packageJSON("yarn", "1.22.22")}},
	{name: "npm's launcher with a node beside it", launcher: yarnCmd, pkg: "yarn 1.22.22", node: beside,
		files: map[string]string{yarnCmd: cmdShim(`node_modules\yarn\bin\yarn.js`), yarnIn: packageJSON("yarn", "1.22.22"),
			beside: "binary"}},
	{name: "Corepack's shim", launcher: yarnCmd, pkg: "corepack 0.37.0", node: windowsNode,
		files: map[string]string{yarnCmd: cmdCorepack(`node_modules\corepack\dist\yarn.js`),
			filepath.Join(roaming, "node_modules", "corepack", "package.json"): packageJSON("corepack", "0.37.0")}},
	{name: "yarn 1's own yarn.cmd, which asks PATH for node", launcher: filepath.Join(roaming, "y1", "bin", "yarn.cmd"),
		pkg: "yarn 1.22.22", node: windowsNode,
		files: map[string]string{filepath.Join(roaming, "y1", "bin", "yarn.cmd"): "@echo off\nnode \"%~dp0\\yarn.js\" %*\n",
			filepath.Join(roaming, "y1", "bin", "node.exe"): "binary",
			filepath.Join(roaming, "y1", "package.json"):    packageJSON("yarn", "1.22.22")}},
	{name: "a program that needs no node", launcher: yarnCmd, pkg: "pnpm 12.30.1",
		files: map[string]string{yarnCmd: cmdNative(`node_modules\yarn\pnpm`), yarnIn: packageJSON("pnpm", "12.30.1")}},
	{name: "a script started without node", launcher: yarnCmd, says: "starts yarn 1.22.22 without node",
		files: map[string]string{yarnCmd: cmdNative(`node_modules\yarn\bin\yarn.js`), yarnIn: packageJSON("yarn", "1.22.22")}},
	{name: "a launcher that runs another program", launcher: yarnCmd, says: "not a launcher of a shape",
		files: map[string]string{yarnCmd: strings.ReplaceAll(cmdShim(`node_modules\yarn\bin\yarn.js`), "_prog=node", "_prog=bun"),
			yarnIn: packageJSON("yarn", "1.22.22")}},
	{name: "a launcher with an argument of its own", launcher: yarnCmd, says: "not a launcher of a shape",
		files: map[string]string{yarnCmd: `node --require x.js "%~dp0\yarn.js" %*`, yarnIn: packageJSON("yarn", "1.22.22")}},
	{name: "a launcher of two files", launcher: yarnCmd, says: "not a launcher of a shape",
		files: map[string]string{yarnCmd: "node \"%~dp0\\a.js\" %*\nnode \"%~dp0\\b.js\" %*\n"}},
	{name: "a .cmd that starts nothing beside it", launcher: yarnCmd, says: "not a launcher of a shape",
		files: map[string]string{yarnCmd: "@echo off\n"}},
	{name: "a .cmd that breaks off", launcher: yarnCmd, flaky: yarnCmd, says: "the disk went away",
		files: map[string]string{yarnCmd: "@echo off\n"}},
	{name: "a launcher with no package", launcher: yarnCmd, says: "no package.json beside it",
		files: map[string]string{yarnCmd: cmdShim(`node_modules\yarn\bin\yarn.js`)}},
	{name: "an .exe", launcher: filepath.Join(roaming, "yarn.exe"), says: "is a program rather than a script",
		files: map[string]string{filepath.Join(roaming, "yarn.exe"): "binary"}},
}

var unixStarters = []starterCase{
	{name: "a link to the script", launcher: unixYarn, links: map[string]string{unixYarn: unixBin}, pkg: "yarn 1.22.22",
		node: unixNode, files: map[string]string{unixBin: "#!/usr/bin/env node\n", unixIn: packageJSON("yarn", "1.22.22")}},
	{name: "a package.json that names no package is passed over", launcher: unixYarn,
		links: map[string]string{unixYarn: unixBin}, pkg: "yarn 1.22.22", node: unixNode,
		files: map[string]string{unixBin: "#!/usr/bin/env node\n", unixIn: packageJSON("yarn", "1.22.22"),
			p("/opt/lib/yarn/bin/package.json"): `{"type":"commonjs"}`}},
	{name: "yarn 1's shell script, the way the node image starts it", launcher: unixYarn,
		links: map[string]string{unixYarn: unixBin}, pkg: "yarn 1.22.22", node: unixNode,
		files: map[string]string{unixBin: shYarn, unixIn: packageJSON("yarn", "1.22.22")}},
	{name: "Corepack's shim", launcher: corepack, pkg: "corepack 0.37.0", node: unixNode,
		files: map[string]string{corepack: shCorepack, corepacks: packageJSON("corepack", "0.37.0")}},
	{name: "Corepack's shim with a node beside it", launcher: corepack, pkg: "corepack 0.37.0",
		node: p("/opt/corepack/shims/node"), files: map[string]string{corepack: shCorepack,
			corepacks: packageJSON("corepack", "0.37.0"), p("/opt/corepack/shims/node"): "binary"}},
	{name: "a shell script of two files", launcher: unixYarn, says: "not a launcher of a shape", files: map[string]string{
		unixYarn: "#!/bin/sh\nexec node \"$basedir/a.js\" \"$@\"\nexec node \"$basedir/b.js\" \"$@\"\n"}},
	{name: "another shell script", launcher: unixYarn, says: "not a launcher of a shape",
		files: map[string]string{unixYarn: "#!/bin/sh\necho no\n"}},
	{name: "a shell script with no package", launcher: unixYarn, says: "no package.json beside it",
		files: map[string]string{unixYarn: shYarn}},
	{name: "a script that breaks off", launcher: unixYarn, flaky: unixYarn, says: "the disk went away",
		files: map[string]string{unixYarn: "#!/usr/bin/env node\n"}},
	{name: "a script with no package", launcher: unixYarn, says: "no package.json beside it",
		files: map[string]string{unixYarn: "#!/usr/bin/env node\n"}},
	{name: "a package.json that breaks off", launcher: unixYarn, links: map[string]string{unixYarn: unixBin}, flaky: unixIn,
		says:  "so which release " + unixYarn + " starts is not known",
		files: map[string]string{unixBin: "#!/usr/bin/env node\n", unixIn: packageJSON("yarn", "1.22.22")}},
	{name: "a version of no number", launcher: unixYarn, links: map[string]string{unixYarn: unixBin},
		says:  "gives a version this program cannot read",
		files: map[string]string{unixBin: "#!/usr/bin/env node\n", unixIn: packageJSON("yarn", "next")}},
	{name: "a script node does not run", launcher: unixYarn, links: map[string]string{unixYarn: unixBin},
		says: "does not name node", files: map[string]string{unixBin: "#!/usr/bin/env bun\n", unixIn: packageJSON("yarn", "1.22.22")}},
}

// WHAT A LAUNCHER STARTS IS READ OUT OF IT, in the shapes npm, Corepack, yarn and
// pnpm write, and any other shape is a sentence instead of a guess. The canary is
// the first case of each table: an ordinary launcher is followed.
func TestALauncherOfYarnOrPnpmIsReadAsAFile(t *testing.T) {
	for platform, cases := range map[string][]starterCase{"windows": windowsStarters, "linux": unixStarters} {
		for _, c := range cases {
			t.Run(platform+" "+c.name, func(t *testing.T) {
				m := npmMachine{files: map[string]string{windowsNode: "binary", unixNode: "binary"}, links: c.links,
					flaky: map[string]bool{c.flaky: true}}
				for path, text := range c.files {
					m.files[path] = text
				}
				if _, there := m.files[c.launcher]; !there {
					m.files[c.launcher] = "a link"
				}
				run := managersOf(m, Environment{Platform: platform}, nil)
				found := run.starters(report.RuntimeYarn, []string{nodeDir, filepath.Dir(unixNode), filepath.Dir(c.launcher)})
				if len(found) != 1 || found[0].path != c.launcher {
					t.Fatalf("found %+v, want %s alone", found, c.launcher)
				}
				l := found[0]
				if c.says != "" {
					if !strings.Contains(l.why, c.says) {
						t.Errorf("says %q, want %q", l.why, c.says)
					}
					return
				}
				if got := l.pkg.Name + " " + l.pkg.Version; got != c.pkg || l.node != c.node || l.why != "" {
					t.Errorf("starts %s on %q (%q), want %s on %q", got, l.node, l.why, c.pkg, c.node)
				}
			})
		}
	}
}
