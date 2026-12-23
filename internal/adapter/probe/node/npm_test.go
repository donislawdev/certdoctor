package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// npmMachine is a machine made of files for the npm rows: contents by path,
// links by path, paths that refuse to open, paths that open and then fail, and
// what a node started there answers.
type npmMachine struct {
	files map[string]string
	links map[string]string
	errs  map[string]error
	flaky map[string]bool
	run   probe.Runner
}

func (m npmMachine) ports() probe.Ports {
	source := func(path string) (io.ReadCloser, error) {
		if err, refused := m.errs[path]; refused {
			return nil, err
		}
		content, ok := m.files[path]
		if !ok {
			return nil, fs.ErrNotExist
		}
		if m.flaky[path] {
			return io.NopCloser(io.MultiReader(strings.NewReader(content), iotest.ErrReader(errors.New("the disk went away")))), nil
		}
		return io.NopCloser(strings.NewReader(content)), nil
	}
	resolve := func(path string) (string, error) {
		if real, ok := m.links[path]; ok {
			return real, nil
		}
		return path, nil
	}
	return probe.Ports{Source: source, Resolve: resolve, Run: m.run}
}

// jsonOf is text as a JSON string, the way .npmrc carries a certificate in ca.
func jsonOf(t *testing.T, text string) string {
	t.Helper()
	raw, err := json.Marshal(text)
	if err != nil {
		t.Fatalf("no JSON: %v", err)
	}
	return string(raw)
}

func selectedAre(got []string, want ...string) bool { return slices.Equal(got, want) }

func sameOff(got, want *report.VerificationOff) bool {
	return got == nil && want == nil || got != nil && want != nil && *got == *want
}

var p = filepath.FromSlash

// The npm on Linux the node image ships, measured 2026-12-15 in node:26: a link
// on PATH to bin/npm-cli.js, which names node through env.
var (
	unixNode   = p("/usr/local/bin/node")
	unixNpm    = p("/usr/local/bin/npm")
	unixNpmDir = p("/usr/local/lib/node_modules/npm")
	unixCLI    = filepath.Join(unixNpmDir, "bin", "npm-cli.js")
	unixUserrc = p("/home/jdoe/.npmrc")
	unixDirs   = []string{p("/usr/local/bin")}
)

func unixMachine() npmMachine {
	return npmMachine{files: map[string]string{
		unixNpm:  "#!/usr/bin/env node\n",
		unixCLI:  "#!/usr/bin/env node\nrequire('../lib/cli.js')(process)\n",
		unixNode: "binary",
		filepath.Join(unixNpmDir, "package.json"): `{"name":"npm","version":"11.21.3"}`,
	}, links: map[string]string{unixNpm: unixCLI}, errs: map[string]error{}, flaky: map[string]bool{}}
}

func unixEnv(variables ...string) Environment {
	return Environment{Platform: "linux", Variables: append([]string{"HOME=/home/jdoe"}, variables...)}
}

// The two npm.cmd scripts on the owner's machine, read 2026-12-15: the one
// Node's installer writes, which starts the npm under npm's prefix, and the one
// npm writes when it installs itself there.
const (
	installerScript = `:: Created by npm, please don't edit manually.
@ECHO OFF

SETLOCAL

SET "NODE_EXE=%~dp0\node.exe"
IF NOT EXIST "%NODE_EXE%" (
  SET "NODE_EXE=node"
)

SET "NPM_PREFIX_JS=%~dp0\node_modules\npm\bin\npm-prefix.js"
SET "NPM_CLI_JS=%~dp0\node_modules\npm\bin\npm-cli.js"
FOR /F "delims=" %%F IN ('CALL "%NODE_EXE%" "%NPM_PREFIX_JS%"') DO (
  SET "NPM_PREFIX_NPM_CLI_JS=%%F\node_modules\npm\bin\npm-cli.js"
)
IF EXIST "%NPM_PREFIX_NPM_CLI_JS%" (
  SET "NPM_CLI_JS=%NPM_PREFIX_NPM_CLI_JS%"
)

"%NODE_EXE%" "%NPM_CLI_JS%" %*
`
	shimScript = `@ECHO off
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

endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\npm\bin\npm-cli.js" %*
`
)

var (
	nodeDir     = p("C:/Program Files/nodejs")
	windowsNode = filepath.Join(nodeDir, "node.exe")
	installer   = filepath.Join(nodeDir, "npm.cmd")
	bundled     = filepath.Join(nodeDir, "node_modules", "npm")
	roaming     = p("C:/Users/jdoe/AppData/Roaming/npm")
	shim        = filepath.Join(roaming, "npm.cmd")
	installed   = filepath.Join(roaming, "node_modules", "npm")
	windowsDirs = []string{nodeDir, roaming}
)

func windowsMachine() npmMachine {
	return npmMachine{files: map[string]string{
		installer:                                installerScript,
		windowsNode:                              "binary",
		shim:                                     shimScript,
		filepath.Join(bundled, "package.json"):   `{"name":"npm","version":"11.21.3"}`,
		filepath.Join(bundled, "npmrc"):          "prefix=${APPDATA}/npm\n",
		filepath.Join(installed, "package.json"): `{"name":"npm","version":"12.2.3"}`,
		filepath.Join(installed, "bin", "npm-cli.js"):    "require('../lib/cli.js')(process)\n",
		filepath.Join(bundled, "bin", "npm-cli.js"):      "require('../lib/cli.js')(process)\n",
		filepath.Join(bundled, "bin", "npm-prefix.js"):   "console.log(config.globalPrefix)\n",
		filepath.Join(installed, "bin", "npm-prefix.js"): "console.log(config.globalPrefix)\n",
	}, links: map[string]string{}, errs: map[string]error{}, flaky: map[string]bool{}}
}

func windowsEnv(variables ...string) Environment {
	return Environment{Platform: "windows",
		Variables: append([]string{"APPDATA=C:/Users/jdoe/AppData/Roaming", "USERPROFILE=C:/Users/jdoe"}, variables...)}
}

// aNodeRow is the row the node probe wrote for this node: its own list, which
// trusts the chain.
func aNodeRow(instance string) report.TrustStore {
	trusted := true
	return report.TrustStore{Runtime: report.RuntimeNode, Instance: instance, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin, TrustsPresentedChain: &trusted, TrustAnchorCount: 1}
}

// askingAgain asks a node of a test's machine once more, as Probe does.
func askingAgain(ports probe.Ports, chain [][]byte) func(string, Environment) report.TrustStore {
	return func(node string, env Environment) report.TrustStore {
		return storeFor(context.Background(), ports, node, env, chain, atNoon())
	}
}

// npmRowsOf writes the npm rows of a machine and checks each against the
// contract, so no test below passes on a row the report would refuse.
func npmRowsOf(t *testing.T, m npmMachine, env Environment, dirs []string, nodes []report.TrustStore,
	chain [][]byte) []report.TrustStore {
	t.Helper()
	ports := m.ports()
	run := managerRun{ports: ports, env: env, asked: askingAgain(ports, chain), reading: newConfigReading(ports, env),
		chain: chain, now: atNoon(), nodes: nodes}
	rows := run.rows(dirs)
	for i := range rows {
		if broken := (report.Finding{Kind: report.FindingTrustStore, Summary: "one row", Source: report.SourceDetected,
			TrustStore: &rows[i]}).Breach(); broken != "" {
			t.Fatalf("the row of %s breaks the contract: %s", rows[i].Instance, broken)
		}
	}
	return rows
}

// AN npm TOLD NOTHING OF ITS OWN POINTS AT THE ROW OF THE NODE IT RUNS ON -
// ADR173, measured with probe S43: a root in NODE_EXTRA_CA_CERTS reached npm.
func TestAnNpmToldNothingPointsAtItsNode(t *testing.T) {
	b := newBench(t)
	rows := npmRowsOf(t, unixMachine(), unixEnv(), unixDirs, []report.TrustStore{aNodeRow(unixNode)},
		[][]byte{b.leaf, b.inter})
	if len(rows) != 1 {
		t.Fatalf("got %d rows for one npm, want 1", len(rows))
	}
	row := rows[0]
	if row.Runtime != report.RuntimeNpm || row.Instance != unixNpm || row.StoreForm != report.StoreBuiltin {
		t.Errorf("the row is %+v, want npm at %s on its node's list", row, unixNpm)
	}
	if row.DefersTo == nil || *row.DefersTo != (report.StoreRef{Runtime: report.RuntimeNode, Instance: unixNode}) {
		t.Errorf("the row points at %+v, want the node it runs on", row.DefersTo)
	}
	if !strings.Contains(row.NotAssessed, "it judges by node "+unixNode) {
		t.Errorf("the row says %q", row.NotAssessed)
	}
}

// A NODE NAMED BY ITS RELEASE IS THE NODE IT REALLY IS. Fedora 44's npm starts
// with #!/usr/bin/node-22, and the node on PATH is a link to that file, so the
// row points at the node found on PATH. Another program whose name only starts
// like node is not followed.
func TestAnNpmNamingItsNodeByReleasePointsAtTheNodeOnPath(t *testing.T) {
	const byRelease = "/usr/bin/node-22"
	m := unixMachine()
	m.links[unixNode] = byRelease
	m.files[unixCLI] = "#!" + byRelease + "\nrequire('../lib/cli.js')(process)\n"
	nodes := []report.TrustStore{aNodeRow(unixNode)}
	row := npmRowsOf(t, m, unixEnv(), unixDirs, nodes, nil)[0]
	if row.DefersTo == nil || row.DefersTo.Instance != unixNode {
		t.Errorf("the row points at %+v (%q), want %s", row.DefersTo, row.NotAssessed, unixNode)
	}
	for _, other := range []string{"/usr/bin/node-sass", "/usr/bin/nodemon", "/usr/bin/node-", "node-22"} {
		m.files[unixCLI] = "#!" + other + "\n"
		row := npmRowsOf(t, m, unixEnv(), unixDirs, nodes, nil)[0]
		if !strings.Contains(row.NotAssessed, "does not name node") {
			t.Errorf("%s was followed: %+v", other, row)
		}
	}
}

// TWO LAUNCHERS STARTING ONE npm ON ONE node ARE ONE ROW - the owner's
// machine: Node's installer's npm.cmd asks the npm beside it for the prefix
// and starts the npm npm installed there, which is the one its own npm.cmd
// starts.
func TestTwoLaunchersOfOneNpmAreOneRow(t *testing.T) {
	m := windowsMachine()
	rows := npmRowsOf(t, m, windowsEnv(), windowsDirs, []report.TrustStore{aNodeRow(windowsNode)}, nil)
	if len(rows) != 1 || rows[0].Instance != installer {
		t.Fatalf("rows %+v, want one, under the launcher PATH reaches first", rows)
	}
	if rows[0].DefersTo == nil || rows[0].DefersTo.Instance != windowsNode {
		t.Errorf("the row points at %+v, want %s", rows[0].DefersTo, windowsNode)
	}
	// The canary: with no npm installed under the prefix, the installer's
	// npm.cmd starts the npm beside it, and the two are two rows.
	delete(m.files, filepath.Join(installed, "bin", "npm-cli.js"))
	if rows := npmRowsOf(t, m, windowsEnv(), windowsDirs, []report.TrustStore{aNodeRow(windowsNode)}, nil); len(rows) != 2 {
		t.Errorf("the canary failed: two npm packages gave %d rows", len(rows))
	}
}

// A LIST OF npm's OWN IS THE ONLY LIST IT TRUSTS - S43: a cafile naming
// another root refused a chain NODE_EXTRA_CA_CERTS would have closed.
func TestAListOfItsOwnIsJudgedAlone(t *testing.T) {
	b := newBench(t)
	chain := [][]byte{b.leaf, b.inter}
	corp := p("/home/jdoe/certs/corp.pem")
	judge := func(root []byte, userrc string, variables ...string) report.TrustStore {
		m := unixMachine()
		m.files[corp] = pemOf(root)
		m.files[unixUserrc] = userrc
		return npmRowsOf(t, m, unixEnv(variables...), unixDirs, []report.TrustStore{aNodeRow(unixNode)}, chain)[0]
	}
	row := judge(b.root, "cafile=~/certs/corp.pem\n")
	if row.TrustsPresentedChain == nil || !*row.TrustsPresentedChain || row.StorePath != corp ||
		row.StoreForm != report.StoreFile || !selectedAre(row.SelectedBy, "PATH", "cafile") {
		t.Errorf("a cafile holding the root gave %+v", row)
	}
	if row.FileEnd != report.FileEndLineBreak {
		t.Errorf("the row says the file ends %v, and it ends with a line break", row.FileEnd)
	}
	if row = judge(b.other, "cafile=~/certs/corp.pem\n"); row.TrustFailure != report.UnknownAuthority {
		t.Errorf("a cafile holding another root gave %+v", row)
	}
	inline := "ca=" + jsonOf(t, pemOf(b.root)) + "\n"
	row = judge(b.other, inline)
	if row.TrustsPresentedChain == nil || !*row.TrustsPresentedChain || row.StorePath != unixUserrc ||
		!selectedAre(row.SelectedBy, "PATH", "ca") {
		t.Errorf("a list written as ca gave %+v", row)
	}
	row = judge(b.other, "", "npm_config_cafile="+corp)
	if row.TrustFailure != report.UnknownAuthority || !selectedAre(row.SelectedBy, "PATH", "npm_config_cafile") {
		t.Errorf("a cafile from the variable gave %+v", row)
	}
}

// A LIST WITH NO CERTIFICATE IN IT TRUSTS NOTHING - S43, ca set to nothing -
// and the row says which list, rather than that it could not read one.
func TestAListWithNoCertificateTrustsNothing(t *testing.T) {
	b := newBench(t)
	corp := p("/etc/ssl/corp.pem")
	for userrc, says := range map[string]string{
		"ca=\n":                      "ca in " + unixUserrc + " holds no certificate",
		"cafile=/etc/ssl/corp.pem\n": corp + ", which cafile in " + unixUserrc + " names, holds no certificate",
	} {
		m := unixMachine()
		m.files[unixUserrc] = userrc
		m.files[corp] = "the certificates are on the wiki\n"
		row := npmRowsOf(t, m, unixEnv(), unixDirs, []report.TrustStore{aNodeRow(unixNode)},
			[][]byte{b.leaf, b.inter})[0]
		if row.TrustFailure != report.UnknownAuthority || !strings.Contains(row.RefusalDetail, says) {
			t.Errorf("%q gave %+v, want a refusal saying %q", userrc, row, says)
		}
	}
}

// STRICT-SSL FALSE CHECKS NO CERTIFICATE - ADR169's row, naming where it was
// set. A value npm passes on without reading as true or false is not guessed.
func TestStrictSSLFalseChecksNoCertificate(t *testing.T) {
	cases := []struct {
		name, userrc string
		variables    []string
		off          *report.VerificationOff
		says         string
	}{
		{"in the user's file", "strict-ssl=false\n", nil,
			&report.VerificationOff{Setting: "strict-ssl", File: unixUserrc}, "strict-ssl is false in " + unixUserrc},
		{"in a variable", "", []string{"NPM_CONFIG_STRICT_SSL=false"},
			&report.VerificationOff{Setting: "NPM_CONFIG_STRICT_SSL"}, "NPM_CONFIG_STRICT_SSL is false, so npm"},
		{"neither true nor false", "strict-ssl=null\n", nil, nil, "neither true nor false"},
		{"empty, which npm reads as true", "strict-ssl=\n", nil, nil, "it judges by node"},
		{"true in a variable", "strict-ssl=false\n", []string{"npm_config_strict_ssl=true"}, nil, "it judges by node"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := unixMachine()
			m.files[unixUserrc] = c.userrc + "\n"
			row := npmRowsOf(t, m, unixEnv(c.variables...), unixDirs, []report.TrustStore{aNodeRow(unixNode)}, nil)[0]
			if !sameOff(row.VerificationOff, c.off) || !strings.Contains(row.NotAssessed, c.says) {
				t.Errorf("got %+v saying %q, want %+v saying %q", row.VerificationOff, row.NotAssessed, c.off, c.says)
			}
		})
	}
}

// AN npm ON A node THAT CHECKS NOTHING BY DEFAULT IS JUDGED BY THAT NODE'S
// LISTS - S43: NODE_TLS_REJECT_UNAUTHORIZED=0 does not reach npm, which asks
// for the check on every connection.
func TestAnNpmWhoseNodeChecksNothingIsJudgedByItsLists(t *testing.T) {
	b := newBench(t)
	off := report.TrustStore{Runtime: report.RuntimeNode, Instance: unixNode, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin, NotAssessed: "NODE_TLS_REJECT_UNAUTHORIZED is 0",
		VerificationOff: &report.VerificationOff{Setting: "NODE_TLS_REJECT_UNAUTHORIZED"}}
	var calls []call
	env := unixEnv()
	env.RejectUnauthorized = "0"
	m := unixMachine()
	m.run = replying(probe.Output{Stdout: answerOf(t, "v26.9.0", [][]byte{b.root}, nil, nil)}, nil, &calls)
	rows := npmRowsOf(t, m, env, unixDirs, []report.TrustStore{off}, [][]byte{b.leaf, b.inter})
	if len(rows) != 1 || rows[0].Runtime != report.RuntimeNpm || rows[0].Instance != unixNpm {
		t.Fatalf("rows %+v, want one npm row", rows)
	}
	if rows[0].VerificationOff != nil || rows[0].TrustsPresentedChain == nil || !*rows[0].TrustsPresentedChain {
		t.Errorf("the row %+v is not the node's lists' answer", rows[0])
	}
	if len(calls) != 1 || calls[0].binary != unixNode {
		t.Errorf("asked %+v, want the node npm runs on, once", calls)
	}
}

// A node THAT TAKES THE PLATFORM'S ANSWER PASSES THE POINTER ON, because a row
// pointed at never points on.
func TestAnNpmWhoseNodeDefersPassesThePointerOn(t *testing.T) {
	ref := report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: "ubuntu"}
	node := report.TrustStore{Runtime: report.RuntimeNode, Instance: unixNode, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreSystem, DefersTo: &ref, NotAssessed: "it judges by system-store ubuntu"}
	row := npmRowsOf(t, unixMachine(), unixEnv(), unixDirs, []report.TrustStore{node}, nil)[0]
	if row.DefersTo == nil || *row.DefersTo != ref || row.StoreForm != report.StoreSystem {
		t.Errorf("the row %+v does not point where its node does", row)
	}
}

// THE PROBE WRITES THE npm ROWS AFTER THE node ROWS, from the one walk of PATH.
func TestTheProbeWritesTheNpmRowsAfterTheNodeRows(t *testing.T) {
	b := newBench(t)
	var calls []call
	var asked []string
	run := replying(probe.Output{Stdout: answerOf(t, "v26.9.0", [][]byte{b.root}, nil, nil)}, nil, &calls)
	ports := unixMachine().ports()
	stores, err := Probe(ports.Source, ports.Resolve, starting(run, &asked), unixDirs, unixEnv(), atNoon)(
		context.Background(), [][]byte{b.leaf, b.inter})
	if err != nil || len(stores) != 2 {
		t.Fatalf("got %d rows (%v), want the node's and the npm's", len(stores), err)
	}
	if stores[0].Runtime != report.RuntimeNode || stores[1].Runtime != report.RuntimeNpm ||
		stores[1].DefersTo == nil || stores[1].DefersTo.Instance != stores[0].Instance {
		t.Errorf("rows %+v, want node and then npm pointing at it", stores)
	}
}

// absent is the content that takes a file away, so an empty file can be one.
const absent = "\x00absent"

// withFiles is a machine with some files changed.
func withFiles(m npmMachine, changes map[string]string) npmMachine {
	m.files = maps.Clone(m.files)
	for path, content := range changes {
		if content == absent {
			delete(m.files, path)
			continue
		}
		m.files[path] = content
	}
	return m
}

// unknownCase is a machine on which the first npm row cannot be judged.
type unknownCase struct {
	name    string
	windows bool
	machine func(npmMachine) npmMachine
	vars    []string
	says    string
}

// AN npm THIS PROGRAM CANNOT PLACE IS UNKNOWN WITH A REASON, never a row that
// guesses which npm runs or which list it reads - inviolable rule 15.
var unknownCases = []unknownCase{
	{"a script that is not npm's", false, func(m npmMachine) npmMachine {
		delete(m.links, unixNpm)
		return withFiles(m, map[string]string{unixNpm: "#!/bin/sh\nexec node ~/npm/cli.js\n"})
	}, nil, "does not lead to bin/npm-cli.js"},
	{"npm-cli.js unreadable", false, flaky(unixCLI), nil, "could not be read"},
	{"a first line naming another interpreter", false, writing(unixCLI, "#!/bin/sh\n"), nil, "does not name node"},
	{"no first line naming anything", false, writing(unixCLI, "require('x')\n"), nil, "does not name node"},
	{"no node on PATH", false, writing(unixNode, absent), nil, "no node it would run on"},
	{"npm 6", false, version(unixNpmDir, "6.14.18"), nil, "older than 8"},
	{"no package.json", false, writing(filepath.Join(unixNpmDir, "package.json"), absent), nil, "could not be read"},
	{"a package that is not npm", false, writing(filepath.Join(unixNpmDir, "package.json"), `{"name":"yarn"}`), nil,
		"does not describe the npm package"},
	{"a version this program cannot read", false, version(unixNpmDir, "next"), nil, "cannot read"},
	{"a user file that is not UTF-8", false, writing(unixUserrc, "ca=\xff\n"), nil, "is not UTF-8"},
	{"a key npm releases read differently", false, same, []string{"npm_config_${X?}=1"}, "names a variable as"},
	{"a userconfig relative to the directory", false, same, []string{"npm_config_userconfig=npmrc"},
		"resolves against the directory"},
	{"a prefix relative to the directory", false, same, []string{"npm_config_prefix=lib"},
		"resolves against the directory"},
	{"a global file that refuses this program", false, refused(p("/usr/local/etc/npmrc"), errors.New("blocked")),
		nil, "could not be read by this program"},
	{"a file inside npm that breaks off", false, flaky(filepath.Join(unixNpmDir, "npmrc")), nil,
		"could not be read by this program"},
	{"a global file named elsewhere that is a pipe", false, refused(p("/etc/npmrc-corp"),
		&file.NotRegular{Path: p("/etc/npmrc-corp"), Mode: fs.ModeNamedPipe}), []string{"npm_config_globalconfig=/etc/npmrc-corp"},
		"could not be read by this program"},
	{"npm.exe", true, writing(filepath.Join(nodeDir, "npm.exe"), "MZ"), nil, "is a program rather than"},
	{"an npm.cmd of another shape", true, writing(installer, "@echo off\nnode %~dp0\\npm.js %*\n"), nil,
		"is not one of the two npm.cmd scripts"},
	{"an npm.cmd that breaks off", true, flaky(installer), nil, "could not be read"},
	{"a bundled npm too old to follow", true, version(bundled, "6.14.18"), nil, "older than 8"},
	{"a bundled npmrc that breaks off", true, flaky(filepath.Join(bundled, "npmrc")), nil, "depends on npm's prefix"},
	{"a prefix the installer's npm.cmd cannot follow", true, same,
		[]string{"npm_config_globalconfig=C:/etc/npmrc", "npm_config_prefix=lib"}, "depends on npm's prefix"},
	{"no node for npm.cmd", true, writing(windowsNode, absent), nil, "no node it would run on"},
}

func same(m npmMachine) npmMachine { return m }

func writing(path, content string) func(npmMachine) npmMachine {
	return func(m npmMachine) npmMachine { return withFiles(m, map[string]string{path: content}) }
}

func version(npmDir, v string) func(npmMachine) npmMachine {
	return writing(filepath.Join(npmDir, "package.json"), `{"name":"npm","version":"`+v+`"}`)
}

// flaky is a machine where this file opens and breaks off - written first, if
// the machine has no such file, so the break is what is read.
func flaky(path string) func(npmMachine) npmMachine {
	return func(m npmMachine) npmMachine {
		if _, there := m.files[path]; !there {
			m = withFiles(m, map[string]string{path: "strict-ssl=true\n"})
		}
		m.flaky = map[string]bool{path: true}
		return m
	}
}

func refused(path string, err error) func(npmMachine) npmMachine {
	return func(m npmMachine) npmMachine {
		m.errs = map[string]error{path: err}
		return m
	}
}

func TestAnNpmThisProgramCannotPlaceIsUnknownWithAReason(t *testing.T) {
	for _, c := range unknownCases {
		t.Run(c.name, func(t *testing.T) {
			m, env, dirs, node := unixMachine(), unixEnv(c.vars...), unixDirs, unixNode
			if c.windows {
				m, env, dirs, node = windowsMachine(), windowsEnv(c.vars...), windowsDirs, windowsNode
			}
			rows := npmRowsOf(t, c.machine(m), env, dirs, []report.TrustStore{aNodeRow(node)}, nil)
			if len(rows) == 0 || rows[0].TrustsPresentedChain != nil || !strings.Contains(rows[0].NotAssessed, c.says) {
				t.Fatalf("rows %+v, want the first unknown saying %q", rows, c.says)
			}
		})
	}
	// The canary: either machine as it stands is one npm pointing at its node,
	// so no case above passes on a reader that understands nothing.
	for _, row := range []report.TrustStore{
		npmRowsOf(t, unixMachine(), unixEnv(), unixDirs, []report.TrustStore{aNodeRow(unixNode)}, nil)[0],
		npmRowsOf(t, windowsMachine(), windowsEnv(), windowsDirs, []report.TrustStore{aNodeRow(windowsNode)}, nil)[0],
	} {
		if row.DefersTo == nil {
			t.Errorf("the canary failed: an ordinary npm gave %+v", row)
		}
	}
}

// AN npm WHOSE NODE HAS NO ROW IS UNKNOWN - the node it runs on is not one this
// program found on PATH, so there is no answer to take.
func TestAnNpmWhoseNodeHasNoRowIsUnknown(t *testing.T) {
	row := npmRowsOf(t, unixMachine(), unixEnv(), unixDirs, []report.TrustStore{}, nil)[0]
	if !strings.Contains(row.NotAssessed, "not a node this program found on PATH") {
		t.Errorf("the row says %q", row.NotAssessed)
	}
}

// A FIRST LINE NAMING node BY ITS PATH IS FOLLOWED to that node.
func TestAFirstLineNamingNodeByPathIsFollowed(t *testing.T) {
	own := p("/opt/node/bin/node")
	m := withFiles(unixMachine(), map[string]string{unixCLI: "#!/opt/node/bin/node\n", own: "binary"})
	row := npmRowsOf(t, m, unixEnv(), unixDirs, []report.TrustStore{aNodeRow(unixNode), aNodeRow(own)}, nil)[0]
	if row.DefersTo == nil || probe.PathKey(row.DefersTo.Instance) != probe.PathKey(own) {
		t.Errorf("the row points at %+v, want %s", row.DefersTo, own)
	}
}
