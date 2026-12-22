package node

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file writes the rows of the package managers that run inside node - npm
// by ADR173, yarn and pnpm by ADR177 - once a file of their own has read what
// their configuration decides.
//
// THREE ANSWERS, AND ONE WRITER FOR ALL OF THEM. A manager told to check nothing
// is named with the setting that says so. One given a list of its own is judged
// by that list alone, because it replaces what its node trusts. One told nothing
// trusts what its node does, so its row points at that node's.

// managerRun is what the rows of the package managers of one run are written
// from.
type managerRun struct {
	ctx   context.Context
	ports probe.Ports
	env   Environment
	// reading is npm's own reading of its configuration, and yarn and pnpm make
	// theirs beside it - they take another directory for ~.
	reading configReading
	chain   [][]byte
	now     time.Time
	// nodes are the node rows of the same run, which a manager's row points at.
	nodes []report.TrustStore
}

// launcher is one package manager on PATH: the file a typed command runs, the
// package it starts and the node it starts it on.
type launcher struct {
	path, dir, node string
	// pkg is what the package in dir says it is, read for yarn and pnpm, whose
	// releases differ in more than a version npm's rows check on their own.
	pkg nodePackage
	// why says which of them is not known, and is empty when all of them are.
	why string
}

// key is what two launchers starting the same package on the same node share.
func (l launcher) key(resolve func(string) (string, error)) string {
	if l.why != "" {
		return "\x00" + probe.IdentityKey(resolve, l.path)
	}
	return probe.IdentityKey(resolve, l.dir) + "\x00" + probe.IdentityKey(resolve, l.node)
}

// oncePerPackage is one row for every package and node a launcher on PATH
// starts. Two launchers starting the same package on the same node are one
// answer, written under the one PATH reaches first - measured on the owner's
// machine 2026-12-15, where the npm.cmd Node's installer wrote and the one npm
// wrote for itself both start npm 12.2.3 on the same node.exe.
func (r managerRun) oncePerPackage(found []launcher, row func(launcher) report.TrustStore) []report.TrustStore {
	var rows []report.TrustStore
	seen := map[string]bool{}
	for _, l := range found {
		key := l.key(r.ports.Resolve)
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, row(l))
	}
	return rows
}

// rows is every row of the three package managers, in the order the report
// names them.
func (r managerRun) rows(pathDirs []string) []report.TrustStore {
	rows := r.oncePerPackage(r.launchers(pathDirs), r.rowFor)
	rows = append(rows, r.oncePerPackage(r.starters(report.RuntimeYarn, pathDirs), r.yarnRow)...)
	return append(rows, r.oncePerPackage(r.starters(report.RuntimePnpm, pathDirs), r.pnpmRow)...)
}

// managerStore is a row of one package manager before anything is known of it.
func managerStore(runtime, path string) report.TrustStore {
	return report.TrustStore{Runtime: runtime, Instance: path, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin}
}

// trustSettings is what one package manager's configuration decides about trust
// once every place is read.
type trustSettings struct {
	// off is the setting that turned the check off, nil while it is on, and
	// offAs what that setting holds - "false" when it is empty.
	off   *report.VerificationOff
	offAs string
	// list is a list of its own, nil when it uses its node's.
	list *givenList
}

// givenList is a list one package manager was given and where it came from.
type givenList struct {
	pem []byte
	// file is the file a setting names, and empty for a list written into a
	// configuration file itself.
	file string
	from origin
	key  string
	// beside are the other settings the list was put together from - pnpm 12
	// alone counts more than one.
	beside []string
}

// place is the file a person opens to change the list.
func (l givenList) place() string {
	if l.file != "" {
		return l.file
	}
	return l.from.file
}

// selector names what chose the list: the key in a file, or the variable.
func (l givenList) selector() string {
	if l.from.variable != "" {
		return l.from.variable
	}
	return l.key
}

// said names the list in a sentence.
func (l givenList) said() string {
	what := configValue{key: l.key, from: l.from}.said()
	if l.file != "" {
		return l.file + ", which " + what + " names,"
	}
	return what
}

// judged writes the row of a manager running on node from what its
// configuration decides, or from why that could not be read.
func (r managerRun) judged(store report.TrustStore, node string, s trustSettings, why string) report.TrustStore {
	switch {
	case why != "":
		store.NotAssessed = why
	case s.off != nil:
		return checksNothing(store, s)
	case s.list != nil:
		return r.onGivenList(store, *s.list)
	default:
		return r.onNode(store, node)
	}
	return store
}

// checksNothing is the row of a manager whose check is turned off - ADR169.
func checksNothing(store report.TrustStore, s trustSettings) report.TrustStore {
	as := s.offAs
	if as == "" {
		as = "false"
	}
	store.NotAssessed = s.off.Setting + " is " + as + where(s.off.File) + ", so " + store.Runtime + " accepts whatever " +
		"certificate a server sends and no store decides anything"
	store.VerificationOff = s.off
	return store
}

// where is " in <file>", or nothing for a variable.
func where(file string) string {
	if file == "" {
		return ""
	}
	return " in " + file
}

// onGivenList judges a manager given a list of its own by Node's rule - only a
// self-signed certificate ends a chain - measured for npm with probe S43, and
// for yarn 1 and 4 and pnpm 8 to 11 with probe S45: an intermediate alone in the
// file was refused by every one of them.
//
// A LIST WITH NO CERTIFICATE IN IT IS A REFUSAL, not a list this program could
// not read: Node finds no certificate in it either, and trusts nothing - S43,
// ca set to nothing.
func (r managerRun) onGivenList(store report.TrustStore, list givenList) report.TrustStore {
	store = r.on(store, list)
	if !bytes.Contains(list.pem, []byte("-----BEGIN")) && len(r.chain) > 0 {
		refused := false
		store.TrustsPresentedChain, store.TrustFailure = &refused, report.UnknownAuthority
		store.RefusalDetail = list.said() + " holds no certificate, so " + store.Runtime + " trusts none"
		return store
	}
	probe.VerifySelfSignedAnchors(&store, list.pem, r.chain, r.now)
	return store
}

// on names a given list as what this row judges.
func (r managerRun) on(store report.TrustStore, list givenList) report.TrustStore {
	store.StoreForm = report.StoreFile
	store.StorePath = list.place()
	store.SelectedBy = append([]string{"PATH", list.selector()}, list.beside...)
	if list.file != "" {
		store.FileEnd = probe.ReadEndOf(r.ports.Source, list.file)
	}
	return store
}

// onNode points a manager with no list of its own at the row of the node it
// runs on - a deferral the contract allows the package managers alone.
func (r managerRun) onNode(store report.TrustStore, runsOn string) report.TrustStore {
	node, found := r.nodeRowOf(runsOn)
	switch {
	case !found:
		store.NotAssessed = "it trusts the lists of " + runsOn + ", which is not a node this program found on PATH"
	case node.VerificationOff != nil:
		return r.nodeListsOf(store, node)
	case node.DefersTo != nil:
		// A NODE THAT TAKES THE PLATFORM'S ANSWER PASSES IT ON: the row points
		// where the node row does, because a row pointed at never points on -
		// settleDeferred in the trust layer.
		ref := *node.DefersTo
		store.StoreForm, store.DefersTo = node.StoreForm, &ref
		store.NotAssessed = "it judges by " + ref.Runtime + " " + ref.Instance
	default:
		store.DefersTo = &report.StoreRef{Runtime: report.RuntimeNode, Instance: node.Instance}
		store.NotAssessed = "it judges by node " + node.Instance
	}
	return store
}

// nodeListsOf judges the node's lists for a manager whose node checks nothing
// by default. NODE_TLS_REJECT_UNAUTHORIZED=0 does not reach these programs,
// which ask for the check on every connection - S43 for npm, S45 for yarn and
// pnpm - so they trust what the node's lists hold, and the node row, which asked
// nothing, cannot say.
//
// YARN 1 SENDS ITS REQUEST FIRST AND THEN REFUSES THE ANSWER, measured by S45:
// the package is not installed, which is the answer this row is about, and the
// server has seen the request.
func (r managerRun) nodeListsOf(manager, node report.TrustStore) report.TrustStore {
	env := r.env
	env.RejectUnauthorized = ""
	store := storeFor(r.ctx, r.ports, node.Instance, env, r.chain, r.now)
	store.Runtime, store.Instance = manager.Runtime, manager.Instance
	return store
}

// nodeRowOf is the row of the node a launcher starts, found by the file it
// really is.
func (r managerRun) nodeRowOf(node string) (report.TrustStore, bool) {
	key := probe.IdentityKey(r.ports.Resolve, node)
	for _, row := range r.nodes {
		if probe.IdentityKey(r.ports.Resolve, row.Instance) == key {
			return row, true
		}
	}
	return report.TrustStore{}, false
}

// noNode is why a manager found with no node to run on is not judged.
const noNode = "no node it would run on was found, beside it or on PATH"

// nodeName is what node's own file is called here.
func (r managerRun) nodeName() string {
	if r.env.Platform == "windows" {
		return "node.exe"
	}
	return "node"
}

// nodeFor is the node a launcher in dir starts: the one beside it when it is
// there, and otherwise the first node on PATH. cmd.exe looks in the directory
// it was started in before PATH, which this program does not follow - the
// descriptor says so.
func (r managerRun) nodeFor(dir string, pathDirs []string) string {
	if beside := filepath.Join(dir, r.nodeName()); probe.Readable(r.ports.Source, beside) {
		return beside
	}
	return r.firstNode(pathDirs)
}

func (r managerRun) firstNode(pathDirs []string) string {
	if hits := probe.OnPath(r.ports.Source, pathDirs, r.nodeName()); len(hits) > 0 {
		return hits[0].Path
	}
	return ""
}

// ownNode is a node named by a path of its own: a file called node, or node and
// the release it is of - node-22, which is what Fedora 44 calls the file its
// nodejs22 package installs and names in npm's first line, measured 2026-12-22.
var ownNode = regexp.MustCompile(`^/(?:[^/]+/)*node(?:-[0-9]+)?$`)

// interpreterOf is the node the first line of a script names: through env, the
// first node on PATH, or a path of its own. Any other interpreter is not node,
// and what it would do is not known.
func (r managerRun) interpreterOf(script string, pathDirs []string) (string, string) {
	text, err := readText(r.ports.Source, script)
	if err != nil {
		return "", fmt.Sprintf("%s could not be read (%v), so which node runs it is not known", script, err)
	}
	return r.interpreterIn(script, text, pathDirs)
}

func (r managerRun) interpreterIn(script, text string, pathDirs []string) (string, string) {
	line, _, _ := strings.Cut(text, "\n")
	words := strings.Fields(strings.TrimPrefix(line, "#!"))
	switch {
	case !strings.HasPrefix(line, "#!"):
	case len(words) == 2 && words[0] == "/usr/bin/env" && words[1] == "node":
		return r.firstNode(pathDirs), ""
	case len(words) == 1 && ownNode.MatchString(words[0]):
		return words[0], ""
	}
	return "", "the first line of " + script + " does not name node in a way this program follows"
}

// nodePackage is what a package.json says of the package beside it.
type nodePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// major is the first number of the version.
	major int
}

// packageAt reads the package.json in dir. The error is the file's - one that is
// not there among them - and the sentence is why what it says is no answer.
func packageAt(reading configReading, dir string) (nodePackage, string, error) {
	path := filepath.Join(dir, "package.json")
	text, err := readText(reading.source, path)
	if err != nil {
		return nodePackage{}, "", err
	}
	var pkg nodePackage
	if json.Unmarshal([]byte(text), &pkg) != nil || pkg.Name == "" {
		return nodePackage{}, path + " does not describe a package", nil
	}
	major, _, _ := strings.Cut(pkg.Version, ".")
	if pkg.major, err = strconv.Atoi(major); err != nil {
		return pkg, fmt.Sprintf("%s %q gives a version this program cannot read", pkg.Name, pkg.Version), nil
	}
	return pkg, "", nil
}
