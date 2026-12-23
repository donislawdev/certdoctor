package node

import (
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/tool/certfacts"
)

// rowFor writes the row of one npm.
func (r managerRun) rowFor(l launcher) report.TrustStore {
	why := l.why
	if why == "" && l.node == "" {
		why = noNode
	}
	if why == "" {
		why = npmVersionWhy(r.reading, l.dir)
	}
	var s trustSettings
	if why == "" {
		s, why = r.settingsFor(l)
	}
	return r.judged(managerStore(report.RuntimeNpm, l.path), l.node, s, why)
}

func (r managerRun) settingsFor(l launcher) (trustSettings, string) {
	layers, why := r.reading.npmLayers(l.dir, l.node)
	if why != "" {
		return trustSettings{}, why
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
func (r configReading) settingsOf(layers []configLayer) (trustSettings, string) {
	var s trustSettings
	strict := configValue{key: keyStrictSSL, value: true}
	for _, layer := range layers {
		for _, v := range layer {
			var why string
			switch v.key {
			case keyStrictSSL:
				strict = v
			case "ca":
				s.list, why = r.inlineList(v)
			case keyCAFile:
				s.list, why = r.fileList(v, s.list)
			}
			if why != "" {
				return trustSettings{}, why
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
func (r configReading) inlineList(v configValue) (*givenList, string) {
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
		return nil, r.carriedBy(v.from.variable)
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
	return &givenList{pem: bundle, from: v.from, key: "ca"}, ""
}

// carriedBy is why a list a variable carries itself is not judged: a row names
// the file its list is in, and this one is in none.
func (r configReading) carriedBy(variable string) string {
	return fmt.Sprintf("%s carries %s's list itself, and this program judges a list of %s's own only where a file "+
		"holds it - cafile, or ca in a configuration file", variable, r.program, r.program)
}

// blocksOf is every PEM block of one entry, written again on its own.
func blocksOf(text string) []byte {
	var out []byte
	rest := []byte(text)
	for {
		block, after := certfacts.NextPEM(rest)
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
func (r configReading) fileList(v configValue, current *givenList) (*givenList, string) {
	raw, isText := v.value.(string)
	switch {
	case !isText && falsy(v.value):
		return current, ""
	case !isText:
		return nil, "cafile in " + v.from.where() + " is not a path, and npm stops on it"
	}
	path, why := r.pathOf(keyCAFile, raw)
	if why != "" {
		return nil, why
	}
	text, err := probe.ReadText(r.source, path)
	switch {
	case errors.Is(err, fs.ErrNotExist), err == nil && text == "":
		return current, ""
	case err != nil:
		return nil, fmt.Sprintf("%s, which cafile in %s names, could not be read by this program (%v)", path,
			v.from.where(), err)
	}
	return &givenList{pem: []byte(text), file: path, from: v.from, key: keyCAFile}, ""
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
func verificationOf(v configValue) (*report.VerificationOff, string) {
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
	return &report.VerificationOff{Setting: keyStrictSSL, File: v.from.file}, ""
}
