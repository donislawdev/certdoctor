package node

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file is what yarn 1 makes of its configuration - ADR177. Read 2026-12-21
// in yarn 1.22.22, the last release of that line, at
// https://github.com/yarnpkg/yarn/tree/v1.22.22/src - registries/base-registry.js,
// npm-registry.js, yarn-registry.js, rc.js and util/rc.js - and measured beside
// it with probe S45.
//
// TWO CONFIGURATIONS, ONE OVER THE OTHER: yarn's own, from yarn_ variables and
// .yarnrc files, and npm's, from npm_config_ variables and .npmrc files. A key in
// any place of the first hides every place of the second. strict-ssl is the
// exception with a reason: yarn's own has a default for it, so npm's is never
// asked, and strict-ssl=false in .npmrc leaves the check on.

// rootsHome is where yarn 1 keeps the files of an account that is root, and what
// it reads ~ as there - util/user-home-dir.js.
const rootsHome = "/usr/local/share"

// yarnClassic is what yarn 1 running on this node trusts.
func (r configReading) yarnClassic(node string, root bool) (trustSettings, string) {
	r, own, npms, why := r.classicBoth(node, root)
	if why != "" {
		return trustSettings{}, why
	}
	if strict, named := firstOf(keyStrictSSL, own...); named {
		switch strict.value {
		case false:
			return offBy(strict, "false"), ""
		case 0.0:
			return offBy(strict, "0"), ""
		case "":
			return offBy(strict, "empty"), ""
		}
	}
	return r.classicList(append(own, npms...))
}

// classicBoth is the two configurations, highest place first in each, and the
// reading they were made by, which has the home directory and the variables the
// way yarn 1 sees them.
func (r configReading) classicBoth(node string, root bool) (as configReading, own, npms []configLayer, why string) {
	home := r.home
	if home == "" {
		return r, nil, nil, r.homeless()
	}
	if why := r.redirectedClassic(home); why != "" {
		return r, nil, nil, why
	}
	if root {
		r.home = rootsHome
	}
	// ${HOME} IN AN .npmrc IS THE HOME DIRECTORY WHATEVER HOME HOLDS -
	// getConfigEnv in npm-registry.js.
	variables := r.lookup
	r.wholeNames, r.lookup = true, func(name string) (string, bool) {
		if name == "HOME" {
			return home, true
		}
		return variables(name)
	}
	if own, why = r.classicPlaces("yarn_", "yarnrc", node, home, r.yarnrcLayer); why != "" {
		return r, nil, nil, why
	}
	npms, why = r.classicPlaces("npm_config_", "npmrc", node, home, r.classicNpmrc)
	return r, own, npms, why
}

// classicList is the list yarn 1 was given: the certificates of the file cafile
// names, and ca only when there is no such file to read. An empty cafile is the
// directory yarn starts in, which is no file either.
func (r configReading) classicList(highestFirst []configLayer) (trustSettings, string) {
	cafile, _ := firstOf(keyCAFile, highestFirst...)
	if cafile.value == "" {
		cafile.value = nil
	}
	ca, _ := firstOf("ca", highestFirst...)
	return r.cafileThenCA(cafile, ca, unreadable)
}

// classicPlaces is one of the two configurations, highest place first: the
// variables, the file under the home directory or the one userconfig names, the
// one under node's prefix, and for root the one under its real home.
func (r configReading) classicPlaces(prefix, name, node, home string,
	read func(string) (configLayer, string)) ([]configLayer, string) {
	variables := r.classicVariables(prefix)
	user := filepath.Join(r.home, "."+name)
	if named, _ := variables.own(keyUserConfig); named.value != nil && named.value != "" {
		text, _ := named.value.(string)
		if !probe.NamesOnePlace(text, r.platform) {
			return nil, r.fromTheStart(named.said(), text)
		}
		user = filepath.Clean(text)
	}
	files := []string{user, filepath.Join(r.globalPrefix(node), "etc", name)}
	if home != r.home {
		files = append(files, filepath.Join(home, "."+name))
	}
	places := []configLayer{variables}
	for _, file := range files {
		layer, why := read(file)
		if why != "" {
			return nil, why
		}
		places = append(places, layer)
	}
	return places, ""
}

// underscored is an underscore after any other character, which mergeEnv turns
// into a dash.
var underscored = regexp.MustCompile(`([^_])_`)

// classicVariables is mergeEnv: every variable with this prefix in any case,
// empty ones included, true and false made what they say, and the last of two
// spellings winning.
func (r configReading) classicVariables(prefix string) configLayer {
	var layer configLayer
	for _, v := range r.named(prefix) {
		switch v.value {
		case "true":
			v.value = true
		case "false":
			v.value = false
		}
		layer.set(underscored.ReplaceAllString(strings.ToLower(v.key), "${1}-"), v.value, v.from)
	}
	return layer
}

// classicNpmrc is one .npmrc as yarn 1 reads it - normalizeConfig in
// npm-registry.js. A ${NAME} of an unset variable stops it whatever key it is in,
// a registry's token included, and so does a file it may not open.
func (r configReading) classicNpmrc(path string) (configLayer, string) {
	entries, why := r.iniEntries(path, missing)
	if why != "" {
		return nil, why
	}
	var layer configLayer
	for _, e := range entries {
		text, isText := e.value.(string)
		v := configValue{key: e.key, value: e.value, from: origin{file: path}}
		if isText {
			out, unset, why := r.filled(text)
			if unset {
				why = "it names a variable that is not set, and yarn 1 stops on it"
			}
			if why != "" {
				return nil, fmt.Sprintf("%s in %s: %s", e.key, path, why)
			}
			v.value = out
		}
		if e.key == keyCAFile && !isText {
			// normalizePath makes text of anything, so a cafile of null is a file of
			// that name in the directory yarn starts in.
			return nil, r.notAPath(v)
		}
		layer.set(v.key, v.value, v.from)
	}
	return layer, ""
}

// redirectedClassic is why yarn 1 starts another yarn in place of itself:
// yarn-path in a .yarnrc, or yarnPath in ~/.yarnrc.yml, the way yarn's own
// "yarn set version" writes it. YARN_IGNORE_PATH turns that off - src/cli/index.js.
func (r configReading) redirectedClassic(home string) string {
	if ignore, _ := r.lookup("YARN_IGNORE_PATH"); ignore != "" && ignore != "0" && !strings.EqualFold(ignore, "false") {
		return ""
	}
	files := []string{filepath.Join(home, ".config", "yarn", "config"), filepath.Join(home, ".config", "yarn"),
		filepath.Join(home, ".yarn", "config"), filepath.Join(home, ".yarnrc")}
	if r.platform != "windows" {
		files = append(files, filepath.FromSlash("/etc/yarn/config"), filepath.FromSlash("/etc/yarnrc"))
	}
	if named, _ := r.lookup("YARN_CONFIG"); named != "" {
		if why := r.onePlace("YARN_CONFIG", named); why != "" {
			return why
		}
		files = append(files, filepath.Clean(named))
	}
	for _, file := range files {
		layer, why := r.yarnrcLayer(file)
		if why != "" {
			return why
		}
		if v, named := firstOf("yarn-path", layer); named {
			return elsewhere(v)
		}
	}
	rc := filepath.Join(home, ".yarnrc.yml")
	text, _, why := r.textAt(rc, directories)
	if why != "" {
		return why
	}
	top, why := topOf(rc, text, "yarnPath")
	if v, named := top.scalars.own("yarnPath"); why == "" && named {
		return elsewhere(v)
	}
	return why
}

// elsewhere is why a yarn that starts another one is not judged.
func elsewhere(v configValue) string {
	return fmt.Sprintf("%s makes it start the yarn at %v instead, which this program does not follow", v.said(), v.value)
}

// yarnrcLayer is one .yarnrc - the format of yarn.lock, read by
// lockfile/parse.js: a key and its value to a line, either of them a bare word or
// a JSON string, with a colon between them allowed. A line of any other shape is
// a sentence: yarn reads the whole file as YAML then, or stops.
func (r configReading) yarnrcLayer(path string) (configLayer, string) {
	text, _, why := r.textAt(path, directories)
	if why != "" {
		return nil, why
	}
	var layer configLayer
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if bare := strings.TrimLeft(line, " "); bare == "" || bare[0] == '#' {
			continue
		}
		key, value, ok := yarnrcPair(line)
		if !ok {
			return nil, probe.UnreadLine(path, i+1)
		}
		layer.set(key, value, origin{file: path})
	}
	return layer, ""
}

func yarnrcPair(line string) (string, any, bool) {
	parts := yarnrcLine.FindStringSubmatch(line)
	if parts == nil {
		return "", nil, false
	}
	name, readsName := yarnrcToken(parts[1])
	key, isText := name.(string)
	value, readsValue := yarnrcToken(parts[2])
	return key, value, readsName && isText && readsValue
}

// yarnrcLine is a key and a value, and a comment after them.
var yarnrcLine = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|[a-zA-Z/.-][^: ,]*)(?::| ) *("(?:[^"\\]|\\.)*"|[^": ,#][^: ,]*) *(?:#.*)?$`)

// yarnrcToken is one word: a JSON string, a number, true or false, or the text it
// is. A word that only starts as one of those - trueish, 8080x - is two to yarn,
// which is no value.
func yarnrcToken(word string) (any, bool) {
	switch {
	case word[0] == '"':
		var text string
		err := json.Unmarshal([]byte(word), &text)
		return text, err == nil
	case strings.HasPrefix(word, "true"), strings.HasPrefix(word, "false"):
		return word == "true", word == "true" || word == "false"
	case word[0] >= '0' && word[0] <= '9':
		number, err := strconv.ParseUint(word, 10, 53)
		return float64(number), err == nil
	}
	return word, strings.ContainsAny(word[:1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/.-")
}
