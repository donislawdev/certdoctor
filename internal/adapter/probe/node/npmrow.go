package node

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// npmSettings is what npm's configuration decides about trust once every
// place is read.
type npmSettings struct {
	// off is the setting that turned the check off, nil while it is on.
	off *report.VerificationOff
	// list is npm's own list, nil when npm uses its node's.
	list *npmList
}

// npmList is a list of npm's own and where it came from.
type npmList struct {
	pem []byte
	// file is the file cafile names, and empty for a list written as ca.
	file string
	from npmFrom
	key  string
}

// place is the file a person opens to change the list.
func (l npmList) place() string {
	if l.file != "" {
		return l.file
	}
	return l.from.file
}

// selector names what chose the list: the key in a file, or the variable.
func (l npmList) selector() string {
	if l.from.variable != "" {
		return l.from.variable
	}
	return l.key
}

// rowFor writes the row of one npm.
func (r npmRun) rowFor(l npmLauncher) report.TrustStore {
	store := report.TrustStore{Runtime: report.RuntimeNpm, Instance: l.path, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin}
	why := l.why
	if why == "" && l.node == "" {
		why = "no node it would run on was found, beside it or on PATH"
	}
	if why == "" {
		why = npmVersionWhy(r.reading, l.npmDir)
	}
	var s npmSettings
	if why == "" {
		s, why = r.settingsFor(l)
	}
	switch {
	case why != "":
		store.NotAssessed = why
	case s.off != nil:
		store.NotAssessed = s.off.Setting + " is false" + where(s.off.File) + ", so npm accepts whatever " +
			"certificate a server sends and no store decides anything"
		store.VerificationOff = s.off
	case s.list != nil:
		return r.ownList(store, *s.list)
	default:
		return r.onNode(store, l)
	}
	return store
}

// where is " in <file>", or nothing for a variable.
func where(file string) string {
	if file == "" {
		return ""
	}
	return " in " + file
}

func (r npmRun) settingsFor(l npmLauncher) (npmSettings, string) {
	layers, why := r.reading.npmLayers(l.npmDir, l.node)
	if why != "" {
		return npmSettings{}, why
	}
	return r.reading.settingsOf(layers)
}

// settingsOf is npm's flattening of the three keys that decide trust - flatten
// in config/lib/definitions/index.js and the definitions of ca, cafile and
// strict-ssl in definitions.js of npm 12.2.3: every place from the lowest, each
// of its keys in order, the last one applied winning. cafile replaces the list
// with the certificates of its file, ca with its own, and a ca of null puts the
// node's list back - measured with probe S43, a ca=null in the user's file over
// a cafile in the global one.
func (r npmReading) settingsOf(layers []npmLayer) (npmSettings, string) {
	var s npmSettings
	strict := npmValue{key: "strict-ssl", value: true}
	for _, layer := range layers {
		for _, v := range layer {
			var why string
			switch v.key {
			case "strict-ssl":
				strict = v
			case "ca":
				s.list, why = r.inlineList(v)
			case "cafile":
				s.list, why = r.fileList(v, s.list)
			}
			if why != "" {
				return npmSettings{}, why
			}
		}
	}
	off, why := verificationOf(strict)
	s.off = off
	return s, why
}

// inlineList is the list a ca value gives - parseField for a list: null puts
// the node's list back, text is trimmed and split into entries at each blank
// line, a list keeps its entries, and each entry is trimmed and expanded. Node
// reads every entry on its own, so a certificate split across two is in
// neither.
func (r npmReading) inlineList(v npmValue) (*npmList, string) {
	var entries []any
	switch value := v.value.(type) {
	case nil:
		return nil, ""
	case string:
		for _, entry := range strings.Split(jsTrim(value), "\n\n") {
			entries = append(entries, entry)
		}
	case []any:
		entries = value
	default:
		return nil, "ca in " + v.from.where() + " is not text, and npm stops on it"
	}
	if v.from.variable != "" {
		return nil, v.from.variable + " carries npm's list itself, and this program judges a list of npm's own " +
			"only where a file holds it - cafile, or ca in a configuration file"
	}
	var bundle []byte
	for _, entry := range entries {
		text, isText := entry.(string)
		if !isText {
			return nil, "ca in " + v.from.where() + " holds an entry that is not text, and npm stops on it"
		}
		expanded, ok := expand(jsTrim(text), r.lookup)
		if !ok {
			return nil, "ca in " + v.from.where() + " " + unsureExpansion
		}
		bundle = append(bundle, blocksOf(expanded)...)
	}
	return &npmList{pem: bundle, from: v.from, key: "ca"}, ""
}

// blocksOf is every PEM block of one entry, written again on its own.
func blocksOf(text string) []byte {
	var out []byte
	rest := []byte(text)
	for {
		block, after := pem.Decode(rest)
		if block == nil {
			return out
		}
		out = append(out, pem.EncodeToMemory(block)...)
		rest = after
	}
}

// fileList is the list cafile gives: npm reads the file it names each time it
// starts, and a value that is false, null or 0, a file that is not there and an
// empty one leave the list as it was - maybeReadFile and the cafile definition
// in definitions.js. Any other value, and any other failure to read, stops npm.
func (r npmReading) fileList(v npmValue, current *npmList) (*npmList, string) {
	raw, isText := v.value.(string)
	switch {
	case !isText && falsy(v.value):
		return current, ""
	case !isText:
		return nil, "cafile in " + v.from.where() + " is not a path, and npm stops on it"
	}
	path, why := r.pathOf("cafile", raw)
	if why != "" {
		return nil, why
	}
	text, err := readText(r.source, path)
	switch {
	case errors.Is(err, fs.ErrNotExist), err == nil && text == "":
		return current, ""
	case err != nil:
		return nil, fmt.Sprintf("%s, which cafile in %s names, could not be read by this program (%v)", path,
			v.from.where(), err)
	}
	return &npmList{pem: []byte(text), file: path, from: v.from, key: "cafile"}, ""
}

// falsy is JavaScript's false for the values ini and JSON give.
func falsy(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case float64:
		return v == 0 || math.IsNaN(v)
	}
	return false
}

// verificationOf reads strict-ssl as npm hands it on - true, and an empty
// value, which parseField makes true, keep the check, and false turns it off.
// Anything else npm passes on as it is, and what the code below it makes of
// that is not read here.
func verificationOf(v npmValue) (*report.VerificationOff, string) {
	on, known := false, false
	switch value := v.value.(type) {
	case bool:
		on, known = value, true
	case string:
		text := jsTrim(value)
		on, known = text == "" || text == "true", text == "" || text == "true" || text == "false"
	}
	switch {
	case !known:
		return nil, "strict-ssl in " + v.from.where() + " is neither true nor false, and what npm makes of it " +
			"is not known"
	case on:
		return nil, ""
	case v.from.variable != "":
		return &report.VerificationOff{Setting: v.from.variable}, ""
	}
	return &report.VerificationOff{Setting: "strict-ssl", File: v.from.file}, ""
}

// ownList judges an npm given a list of its own by Node's rule - only a
// self-signed certificate ends a chain - measured for npm with probe S43: an
// intermediate alone in cafile was refused.
//
// A LIST WITH NO CERTIFICATE IN IT IS A REFUSAL, not a list this program could
// not read: Node finds no certificate in it either, and trusts nothing - S43,
// ca set to nothing.
func (r npmRun) ownList(store report.TrustStore, list npmList) report.TrustStore {
	store.StoreForm = report.StoreFile
	store.StorePath = list.place()
	store.SelectedBy = []string{"PATH", list.selector()}
	if list.file != "" {
		store.FileEnd = probe.ReadEndOf(r.ports.Source, list.file)
	}
	if !bytes.Contains(list.pem, []byte("-----BEGIN")) && len(r.chain) > 0 {
		what := list.key + " in " + list.from.where()
		if list.file != "" {
			what = list.file + ", which " + what + " names,"
		}
		refused := false
		store.TrustsPresentedChain, store.TrustFailure = &refused, report.UnknownAuthority
		store.RefusalDetail = what + " holds no certificate, so npm trusts none"
		return store
	}
	probe.VerifySelfSignedAnchors(&store, list.pem, r.chain, r.now)
	return store
}

// onNode points an npm with no list of its own at the row of the node it runs
// on - a deferral the contract allows npm alone.
func (r npmRun) onNode(store report.TrustStore, l npmLauncher) report.TrustStore {
	node, found := r.nodeRowOf(l.node)
	switch {
	case !found:
		store.NotAssessed = "it trusts the lists of " + l.node + ", which is not a node this program found on PATH"
	case node.VerificationOff != nil:
		return r.nodeListsOf(l, node)
	case node.DefersTo != nil:
		// A NODE THAT TAKES THE PLATFORM'S ANSWER PASSES IT ON: the npm row
		// points where the node row does, because a row pointed at never points
		// on - settleDeferred in the trust layer.
		ref := *node.DefersTo
		store.StoreForm, store.DefersTo = node.StoreForm, &ref
		store.NotAssessed = "it judges by " + ref.Runtime + " " + ref.Instance
	default:
		store.DefersTo = &report.StoreRef{Runtime: report.RuntimeNode, Instance: node.Instance}
		store.NotAssessed = "it judges by node " + node.Instance
	}
	return store
}

// nodeListsOf judges the node's lists for an npm whose node checks nothing by
// default. NODE_TLS_REJECT_UNAUTHORIZED=0 does not reach npm, which asks for
// the check on every connection - S43 - so npm trusts what the node's lists
// hold, and the node row, which asked nothing, cannot say.
func (r npmRun) nodeListsOf(l npmLauncher, node report.TrustStore) report.TrustStore {
	env := r.env
	env.RejectUnauthorized = ""
	store := storeFor(r.ctx, r.ports, node.Instance, env, r.chain, r.now)
	store.Runtime, store.Instance = report.RuntimeNpm, l.path
	return store
}

// nodeRowOf is the row of the node a launcher starts, found by the file it
// really is.
func (r npmRun) nodeRowOf(node string) (report.TrustStore, bool) {
	key := probe.IdentityKey(r.ports.Resolve, node)
	for _, row := range r.nodes {
		if probe.IdentityKey(r.ports.Resolve, row.Instance) == key {
			return row, true
		}
	}
	return report.TrustStore{}, false
}
