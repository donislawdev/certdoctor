package node

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file writes the pnpm rows - ADR177, decided by the owner 2026-12-21 - and
// reads what pnpm 8 to 11 make of their configuration. pnpm 12 is a program of
// its own, and pnpmnative.go is its.
//
// READ 2026-12-21 IN THE RELEASED PACKAGES AND IN THE SOURCE OF pnpm 11.29.1 at
// https://github.com/pnpm/pnpm/tree/v11.29.1/config/reader/src - loadNpmrcFiles.ts
// and dirs.ts - and in dist/pnpm.cjs of 10.34.10 for the line before it, which
// carries npm-conf 3.0.3. Measured beside both with probe S45, where pnpm 8.15.9
// and 9.15.9 answered as 10 did, but for a list of one registry's own.

// pnpmRow writes the row of one pnpm.
func (r managerRun) pnpmRow(l launcher) report.TrustStore {
	store := managerStore(report.RuntimePnpm, l.path)
	reading := r.reading.as("pnpm")
	var s trustSettings
	why := l.why
	switch {
	case why != "":
	case l.native() && l.pkg.major == 12:
		return r.pnpmNative(store, reading)
	case l.node == "" && !l.native():
		why = noNode
	case l.pkg.Name == "corepack":
		// NO SETTING MAKES THESE AGREE, so there is no question to ask first.
		why = "Corepack starts the pnpm each project names, and what that one trusts depends on its release - pnpm 11 " +
			"and earlier trust what node " + l.node + " does, and pnpm 12 this machine's own store"
	case l.pkg.Name == "pnpm" && l.pkg.major >= 8 && l.pkg.major <= 10:
		s, why = reading.pnpm10(l.node, r.env.Target)
	case l.pkg.Name == "pnpm" && l.pkg.major == 11:
		s, why = reading.pnpm11(r.env.Target)
	default:
		why = notMeasured(l.pkg, "pnpm 8 to 12")
	}
	return r.judged(store, l.node, s, why)
}

// pnpm10 is what pnpm 8, 9 and 10 trust: npm_config_ variables over the user's
// .npmrc over the global one over rc in pnpm's own directory. A cafile in rc
// counts for nothing, because pnpm reads the files cafile names before it adds
// that place.
func (r configReading) pnpm10(node string, target probe.Target) (trustSettings, string) {
	places, why := r.pnpm10Places(node)
	if why != "" {
		return trustSettings{}, why
	}
	if why := r.perRegistry(target, places...); why != "" {
		return trustSettings{}, why
	}
	// ONLY THE WORD false TURNS IT OFF. 0 stays text, and an empty value is true.
	if strict, _ := firstOf(keyStrictSSL, places...); strict.value == false || strict.value == "false" {
		return offBy(strict, "false"), ""
	}
	cafile, _ := firstOf(keyCAFile, places[:len(places)-1]...)
	ca, _ := firstOf("ca", places...)
	return r.cafileThenCA(cafile, ca, missing)
}

// pnpm10Places is the variables and the files, highest first.
func (r configReading) pnpm10Places(node string) ([]configLayer, string) {
	variables, why := r.pnpm10Variables()
	if why != "" {
		return nil, why
	}
	files, why := r.pnpm10Files(node, variables)
	if why != "" {
		return nil, why
	}
	places := []configLayer{variables}
	for _, file := range files {
		layer, why := r.pnpmLayer(file, false)
		if why != "" {
			return nil, why
		}
		places = append(places, layer)
	}
	return places, ""
}

// pnpm10Files is the user's file, the global one and rc.
func (r configReading) pnpm10Files(node string, variables configLayer) ([]string, string) {
	if r.home == "" {
		return nil, r.homeless()
	}
	paths := map[string]string{keyUserConfig: filepath.Join(r.home, ".npmrc"), "prefix": r.globalPrefix(node)}
	for _, key := range []string{keyUserConfig, "prefix", "globalconfig"} {
		v, named := variables.own(key)
		if !named {
			continue
		}
		text, _ := v.value.(string)
		path, why := r.placed(v.from.variable, text)
		if why != "" {
			return nil, why
		}
		paths[key] = path
	}
	if paths["globalconfig"] == "" {
		paths["globalconfig"] = filepath.Join(paths["prefix"], "etc", "npmrc")
	}
	dir, why := r.pnpmDirectory()
	return []string{paths[keyUserConfig], paths["globalconfig"], filepath.Join(dir, "rc")}, why
}

// pnpm10Variables is the npm_config_ variables that are not empty.
func (r configReading) pnpm10Variables() (configLayer, string) {
	var layer configLayer
	for _, v := range r.named("npm_config_") {
		key := dashed(v.key)
		if v.value == "" || !r.reads(key) && !strings.HasPrefix(key, "//") {
			continue
		}
		raw, _ := v.value.(string)
		text, unset, why := r.filled(strings.TrimSpace(raw))
		if unset {
			why = "it names a variable that is not set"
		}
		if why != "" {
			return nil, v.from.variable + ": " + why
		}
		layer.set(key, text, v.from)
	}
	return layer, ""
}

// cafileThenCA is the list of a program that takes the file cafile names over
// ca, and ca only when that file is not there - or is one passed says it passes
// over. A file with no certificate in it is still the list.
func (r configReading) cafileThenCA(cafile, ca configValue, passed passedOver) (trustSettings, string) {
	switch value := cafile.value.(type) {
	case nil:
	case string:
		path, why := r.placed(keyCAFile, value)
		if why != "" {
			return trustSettings{}, why
		}
		text, there, why := r.textAt(path, passed)
		if why != "" || there {
			return trustSettings{list: fromFile(path, text, cafile)}, why
		}
	default:
		if value != false {
			return trustSettings{}, r.notAPath(cafile)
		}
	}
	list, why := r.written(ca)
	return trustSettings{list: list}, why
}

// pnpmLayer is one .npmrc as pnpm 8 to 11 read it.
//
// A ${NAME} OF AN UNSET VARIABLE SPLITS THEM. pnpm 11 puts nothing in its place
// and reads on. pnpm 10 and earlier drop the whole file, with a warning - a
// token's variable that is not set takes the cafile beside it away - and drop it
// for a value in double quotes that is not JSON as well, which is what a Windows
// path in them is.
func (r configReading) pnpmLayer(path string, lossy bool) (configLayer, string) {
	entries, why := r.iniEntries(path, unreadable)
	if why != "" {
		return nil, why
	}
	var layer configLayer
	for _, e := range entries {
		key, unset, why := r.filled(e.key)
		value := e.value
		text, isText := e.value.(string)
		if isText && why == "" {
			var unsetToo bool
			value, unsetToo, why = r.filled(text)
			unset = unset || unsetToo
			if key == keyStrictSSL && strings.Contains(text, "${") {
				why = switchFromVariable
			}
		}
		switch {
		case why != "" && (!lossy || r.concerns(e.key)):
			return nil, fmt.Sprintf("%s in %s: %s", e.key, path, why)
		case why != "":
			continue
		case !lossy && (unset || isText && brokenQuotes(text)):
			return nil, ""
		}
		layer.set(key, value, origin{file: path})
	}
	return layer, ""
}

// switchFromVariable is why a strict-ssl a variable gives is not read: whether
// the word it becomes is still true or false differs between releases.
const switchFromVariable = "its value comes from a variable, and whether pnpm reads that as true or false is not known here"

// concerns says a key could be one this reading is about - by its name, or
// because a variable in the name could make it one.
func (r configReading) concerns(key string) bool {
	return r.reads(key) || strings.Contains(key, "${") || strings.HasSuffix(key, ":cafile") || strings.HasSuffix(key, ":ca")
}

// brokenQuotes says a value kept its double quotes because what is in them is
// not JSON.
func brokenQuotes(text string) bool {
	return len(text) > 1 && text[0] == '"' && text[len(text)-1] == '"' && !json.Valid([]byte(text))
}

// pnpmDirectory is where pnpm keeps files of its own - getConfigDir in dirs.ts,
// the same in 10 and 11.
func (r configReading) pnpmDirectory() (string, string) {
	if dir, _ := r.lookup("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "pnpm"), r.onePlace("XDG_CONFIG_HOME", dir)
	}
	if dir, _ := r.lookup("LOCALAPPDATA"); dir != "" && r.platform == "windows" {
		return filepath.Join(dir, "pnpm", "config"), r.onePlace("LOCALAPPDATA", dir)
	}
	switch {
	case r.home == "":
		return "", r.homeless()
	case r.platform == "darwin":
		return filepath.Join(r.home, "Library", "Preferences", "pnpm"), ""
	}
	return filepath.Join(r.home, ".config", "pnpm"), ""
}

// pnpm11 is what pnpm 11 trusts, highest first: pnpm_config_ca, ca in
// config.yaml, then auth.ini in pnpm's own directory over the user's .npmrc, and
// under all of them pnpm_config_cafile and cafile in config.yaml - loadCAFile
// and getCA. It reads no npm_config_ variable but the ones named below, and no
// global .npmrc.
func (r configReading) pnpm11(target probe.Target) (trustSettings, string) {
	p, why := r.pnpm11Places()
	if why == "" {
		why = r.perRegistry(target, p.variables, p.auth, p.user)
	}
	if why != "" {
		return trustSettings{}, why
	}
	if off, why := r.pnpmSwitch(p); why != "" || off.off != nil {
		return off, why
	}
	if v, named := r.pnpmVariable("ca"); named {
		return trustSettings{}, r.carriedBy(v.from.variable)
	}
	if p.settings.Keys["ca"] {
		return trustSettings{}, "ca in " + p.settings.path + " is pnpm's own list, written where this program does not read one"
	}
	list, why := r.pnpm11List(p)
	return trustSettings{list: list}, why
}

// pnpm11Places is where pnpm 11 keeps its settings.
func (r configReading) pnpm11Places() (pnpmPlaces, string) {
	dir, why := r.pnpmDirectory()
	if why != "" {
		return pnpmPlaces{}, why
	}
	return r.pnpmPlaces(dir, true, func(path string) (configLayer, string) { return r.pnpmLayer(path, true) })
}

// pnpm11List is the list of the two .npmrc files, or the one cafile names above
// or below them.
//
// ONLY THE HIGHEST cafile IS EVER READ, and it becomes the ca of the file it is
// in. So a cafile in auth.ini that names nothing takes the one in the user's
// .npmrc away, while the user's ca still counts - measured with probe S45.
func (r configReading) pnpm11List(p pnpmPlaces) (*givenList, string) {
	layers := []configLayer{p.auth, p.user}
	var read *givenList
	in := -1
	for i, layer := range layers {
		v, _ := layer.own(keyCAFile)
		text, isText := v.value.(string)
		if !isText {
			continue
		}
		if text != "" {
			path, why := r.under(filepath.Dir(v.from.file), keyCAFile, text)
			if why != "" {
				return nil, why
			}
			if read, why = r.quietly(path, v); why != "" {
				return nil, why
			}
		}
		in = i
		break
	}
	for i, layer := range layers {
		if i == in && read != nil {
			return read, ""
		}
		if ca, named := layer.own("ca"); named {
			if list, why := r.written(ca); why != "" || list != nil {
				return list, why
			}
			break
		}
	}
	v, named := r.pnpmVariable(keyCAFile)
	if !named {
		v, _ = p.settings.scalars.own(keyCAFile)
	}
	text, _ := v.value.(string)
	switch {
	case text == "":
		return nil, ""
	case strings.Contains(text, "${"):
		return nil, v.said() + " names a variable, and whether pnpm fills it there is not known here"
	case !probe.NamesOnePlace(text, r.platform):
		return nil, r.fromTheStart(v.said(), text)
	}
	return r.quietly(filepath.Clean(text), v)
}

// quietly is the list in a file pnpm 11 reads without a word when it cannot: a
// file that is not there, may not be opened or holds nothing is no list.
func (r configReading) quietly(path string, v configValue) (*givenList, string) {
	text, _, why := r.textAt(path, unreadable)
	if why != "" || strings.TrimSpace(text) == "" {
		return nil, why
	}
	return fromFile(path, text, v), ""
}

// pnpmPlaces is where pnpm 11 and 12 keep their settings: config.yaml and
// auth.ini in pnpm's own directory, the user's .npmrc, and the variables that
// give one registry a setting.
type pnpmPlaces struct {
	settings              yamlTop
	auth, user, variables configLayer
}

func (r configReading) pnpmPlaces(dir string, tilde bool, read func(string) (configLayer, string)) (pnpmPlaces, string) {
	var p pnpmPlaces
	settings := filepath.Join(dir, "config.yaml")
	text, _, why := r.textAt(settings, missing)
	if why != "" {
		return p, why
	}
	asked := []string{keyCAFile, "strictSsl", "npmrcAuthFile"}
	if r.proxies {
		asked = append(asked, pnpmProxyNames...)
	}
	if p.settings, why = topOf(settings, text, asked...); why != "" {
		return p, why
	}
	user, why := r.pnpmUserFile(p.settings, tilde)
	if why != "" {
		return p, why
	}
	if p.auth, why = read(filepath.Join(dir, "auth.ini")); why != "" {
		return p, why
	}
	p.user, why = read(user)
	p.variables = append(r.named("npm_config_"), r.named("pnpm_config_")...)
	return p, why
}

// pnpmUserFile is the user's .npmrc for pnpm 11 and 12: where one of pnpm's own
// variables, npmrcAuthFile in config.yaml or npm's variable puts it, and
// otherwise under the home directory. pnpm 12 reads no ~.
func (r configReading) pnpmUserFile(settings yamlTop, tilde bool) (string, string) {
	v, named := r.pnpmVariable("npmrc_auth_file")
	if !named {
		v, named = r.pnpmVariable(keyUserConfig)
	}
	if !named {
		v, _ = settings.scalars.own("npmrcAuthFile")
		named = v.value != nil && v.value != ""
	}
	if !named {
		v, named = r.variable("npm_config_userconfig", "NPM_CONFIG_USERCONFIG")
	}
	text, _ := v.value.(string)
	switch {
	case !named && r.home == "":
		return "", r.homeless()
	case !named:
		return filepath.Join(r.home, ".npmrc"), ""
	case !tilde && !probe.NamesOnePlace(text, r.platform):
		return "", r.fromTheStart(v.said(), text)
	}
	return r.placed(v.said(), text)
}

// pnpmVariable is one setting of pnpm's own given by a variable, whose name is
// all in lower case or all in capitals. An empty one is not set.
func (r configReading) pnpmVariable(setting string) (configValue, bool) {
	return r.variable("pnpm_config_"+setting, "PNPM_CONFIG_"+strings.ToUpper(setting))
}

// variable is the first of these variables that is there, and whether it holds
// anything.
func (r configReading) variable(names ...string) (configValue, bool) {
	for _, name := range names {
		if value, set := r.lookup(name); set {
			return configValue{key: name, value: value, from: origin{variable: name}}, value != ""
		}
	}
	return configValue{}, false
}

// pnpmSwitch is strict-ssl for pnpm 11 and 12: pnpm's own variable, strictSsl in
// config.yaml, and strict-ssl in auth.ini and then in the user's file. Only the
// words true and false say anything, except that any other word in auth.ini hides
// the user's from pnpm 11.
func (r configReading) pnpmSwitch(p pnpmPlaces) (trustSettings, string) {
	if v, _ := r.pnpmVariable("strict_ssl"); v.value == "false" {
		return offBy(v, "false"), ""
	} else if v.value == "true" {
		return trustSettings{}, ""
	}
	if v, named := p.settings.scalars.own("strictSsl"); named {
		word, _ := p.settings.Word("strictSsl")
		switch {
		case word.Quoted || v.value != "true" && v.value != "false":
			return trustSettings{}, v.said() + " is neither true nor false, and what pnpm makes of it is not known"
		case v.value == "false":
			return offBy(v, "false"), ""
		}
		return trustSettings{}, ""
	}
	if v, _ := firstOf(keyStrictSSL, p.auth, p.user); v.value == false {
		return offBy(v, "false"), ""
	}
	return trustSettings{}, ""
}
