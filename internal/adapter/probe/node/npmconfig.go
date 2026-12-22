package node

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is where npm's configuration comes from and which value wins -
// config/lib/index.js of npm 12.2.3, read 2026-12-15 at
// https://github.com/npm/cli/tree/v12.2.3/workspaces/config/lib - ADR173.
//
// FIVE PLACES, LOWEST FIRST: npm's defaults, the npmrc file inside npm itself,
// the global file, the user's file and the npm_config_ variables. A key from a
// higher place wins, and inside one place the keys count in the order they were
// first written - so "ca" after "cafile" in one file beats it, measured with
// probe S43.
//
// ONE PLACE IS NOT FOLLOWED, AND THE DESCRIPTOR SAYS SO: the project's .npmrc,
// found by walking up from the directory npm starts in. Which directory that is
// belongs to whoever types the command, not to this machine.

// npmKeys are the keys this probe reads: three decide what npm trusts, three
// where its files are.
var npmKeys = []string{"ca", keyCAFile, keyStrictSSL, "prefix", keyUserConfig, "globalconfig"}

// decides says a key is one of them.
func decides(key string) bool { return slices.Contains(npmKeys, key) }

// origin is where one value came from: a configuration file, or a variable.
// Both are empty for npm's own defaults.
type origin struct {
	file     string
	variable string
}

// where names a place in a sentence.
func (f origin) where() string {
	switch {
	case f.variable != "":
		return f.variable
	case f.file != "":
		return f.file
	}
	return "npm's defaults"
}

// configValue is one key of one place, with the value the parser left it.
type configValue struct {
	key   string
	value any
	from  origin
}

// said names a value in a sentence: the variable that carries it, or its key and
// the file that key is in.
func (v configValue) said() string {
	if v.from.variable != "" {
		return v.from.variable
	}
	return v.key + " in " + v.from.where()
}

// configLayer is one place, its keys in the order npm counts them.
type configLayer []configValue

// set files a key the way a JavaScript object does: a key already there takes
// the new value in its old place.
func (l *configLayer) set(key string, value any, from origin) {
	for i := range *l {
		if (*l)[i].key == key {
			(*l)[i].value, (*l)[i].from = value, from
			return
		}
	}
	*l = append(*l, configValue{key: key, value: value, from: from})
}

// own is the value this place holds for a key, if it holds one.
func (l configLayer) own(key string) (configValue, bool) {
	for _, v := range l {
		if v.key == key {
			return v, true
		}
	}
	return configValue{}, false
}

// highestFirst turns the places, kept lowest first, round for a lookup - npm's
// get walks from the highest place down.
func highestFirst(layers []configLayer) []configLayer {
	reversed := slices.Clone(layers)
	slices.Reverse(reversed)
	return reversed
}

// configReading is what a package manager's reading of its configuration depends
// on beside the files: the variables, the home directory a leading ~ stands for,
// the platform, and the ports files are read and links resolved through. program
// is whose reading it is, for the sentences.
type configReading struct {
	program   string
	source    func(string) (io.ReadCloser, error)
	resolve   func(string) (string, error)
	variables []string
	lookup    func(string) (string, bool)
	home      string
	platform  string
	// wholeNames says everything between ${ and } is a variable's name, so a
	// fallback written there makes a name no variable has - yarn 1 alone.
	wholeNames bool
}

// newConfigReading reads what npm's reading needs of the environment once. The
// readings of yarn and pnpm are made from it with as.
func newConfigReading(ports probe.Ports, env Environment) configReading {
	lookup := variablesLookup(env.Variables, env.Platform)
	return configReading{program: report.RuntimeNpm, source: ports.Source, resolve: ports.Resolve, variables: env.Variables, lookup: lookup,
		home: homeOf(lookup, env.Platform), platform: env.Platform}
}

// npmLayers is the five places of one npm package running on one node, lowest
// first. The second answer is why this program cannot say what that npm reads.
func (r configReading) npmLayers(npmDir, node string) ([]configLayer, string) {
	defaults := configLayer{}
	defaults.set("ca", nil, origin{})
	defaults.set(keyStrictSSL, true, origin{})
	defaults.set("prefix", r.globalPrefix(node), origin{})
	defaults.set(keyUserConfig, "~/.npmrc", origin{})
	builtin, why := r.fileLayer(filepath.Join(npmDir, "npmrc"))
	if why != "" {
		return nil, why
	}
	env, why := r.environmentLayer()
	if why != "" {
		return nil, why
	}
	userFile, why := r.pathFrom(keyUserConfig, env, builtin, defaults)
	if why != "" {
		return nil, why
	}
	user, why := r.fileLayer(userFile)
	if why != "" {
		return nil, why
	}
	globalFile, why := r.globalFile(env, user, builtin, defaults)
	if why != "" {
		return nil, why
	}
	global, why := r.fileLayer(globalFile)
	if why != "" {
		return nil, why
	}
	return []configLayer{defaults, builtin, global, user, env}, ""
}

// globalPrefix is npm's default prefix: PREFIX when it is set, else on Windows
// the directory node is in and elsewhere the one above it, under DESTDIR when
// that is set - loadGlobalPrefix in config/lib/index.js. Node's own path is
// the one it was started by on Windows and the file it really is elsewhere -
// process.execPath, from uv_exepath in libuv's src/win/util.c and
// src/unix/linux.c, read 2026-12-15 at https://github.com/libuv/libuv/tree/v1.x/src
func (r configReading) globalPrefix(node string) string {
	if prefix, _ := r.lookup("PREFIX"); prefix != "" {
		return prefix
	}
	if r.platform == "windows" {
		return filepath.Dir(node)
	}
	prefix := filepath.Dir(filepath.Dir(probe.Resolved(r.resolve, node)))
	if destination, _ := r.lookup("DESTDIR"); destination != "" {
		prefix = filepath.Join(destination, prefix)
	}
	return prefix
}

// globalFile is the global file npm reads: globalconfig where a place names
// it, else etc/npmrc under the prefix - the getter loadDefaults puts in place
// of a default, asked once the user's file is read.
func (r configReading) globalFile(env, user, builtin, defaults configLayer) (string, string) {
	for _, layer := range []configLayer{env, user, builtin} {
		if _, named := layer.own("globalconfig"); named {
			return r.pathFrom("globalconfig", layer)
		}
	}
	prefix, why := r.pathFrom("prefix", env, user, builtin, defaults)
	if why != "" {
		return "", why
	}
	return filepath.Join(prefix, "etc", "npmrc"), ""
}

// pathFrom is the path the highest of these places gives a key. npm's defaults
// name every key this is asked for, so some place always does.
func (r configReading) pathFrom(key string, highestFirst ...configLayer) (string, string) {
	v := configValue{key: key}
	for _, layer := range highestFirst {
		if own, named := layer.own(key); named {
			v = own
			break
		}
	}
	raw, isText := v.value.(string)
	if !isText {
		return "", fmt.Sprintf("%s in %s is not a path, and npm stops on it", key, v.from.where())
	}
	return r.pathOf(key, raw)
}

// fileLayer reads one configuration file the way npm does: a file it cannot
// read - not there, not allowed, a directory - is a place with nothing in it.
//
// ANY OTHER FAILURE IS SAID, AND NOT TAKEN AS EMPTY THE WAY npm TAKES IT. It
// may be this program's own: a file on another host is refused here and read
// by npm, and one too large is not handed to the parser.
func (r configReading) fileLayer(path string) (configLayer, string) {
	entries, why := r.iniEntries(path, unreadable)
	if why != "" {
		return nil, why
	}
	layer := configLayer{}
	for _, e := range entries {
		if why := r.keep(&layer, e.key, e.value, origin{file: path}); why != "" {
			return nil, path + ": " + why
		}
	}
	return layer, ""
}

// iniEntries is the top of one file, read by the ini package's rules.
func (r configReading) iniEntries(path string, passed passedOver) ([]iniEntry, string) {
	text, _, why := r.textAt(path, passed)
	if why != "" {
		return nil, why
	}
	top, why := decodeIni(text)
	if why != "" {
		return nil, path + ": " + why
	}
	return top.entries, ""
}

// passedOver is which files a program takes as not there at all. Each value
// takes in the ones before it.
type passedOver int

const (
	missing passedOver = iota
	directories
	// unreadable - and a file this account may not open.
	unreadable
)

// textAt reads one file a configuration is in, or names. there is false for a
// file the program passes over, and the sentence is why this program cannot say
// what the other one reads from it.
func (r configReading) textAt(path string, passed passedOver) (text string, there bool, why string) {
	text, err := readText(r.source, path)
	var notRegular *file.NotRegular
	switch {
	case errors.Is(err, fs.ErrNotExist),
		passed >= directories && errors.As(err, &notRegular) && notRegular.Mode.IsDir(),
		passed >= unreadable && errors.Is(err, fs.ErrPermission):
		return "", false, ""
	case err != nil:
		return "", false, fmt.Sprintf("%s could not be read by this program (%v), so what %s reads from it is unknown",
			path, err, r.program)
	}
	return text, true, ""
}

// environmentLayer is loadEnv: every variable whose name starts with
// npm_config_ in any case and whose value is not empty, the rest of the name in
// lower case with each _ after its first character turned into - , except a
// name starting with //, which stays as it is.
func (r configReading) environmentLayer() (configLayer, string) {
	layer := configLayer{}
	for _, v := range r.named("npm_config_") {
		if v.value == "" {
			continue
		}
		if why := r.keep(&layer, dashed(v.key), v.value, v.from); why != "" {
			return nil, why
		}
	}
	return layer, ""
}

// named is every variable whose name starts with prefix in any case, its key
// the rest of the name as it was written.
func (r configReading) named(prefix string) configLayer {
	var found configLayer
	for _, variable := range r.variables {
		name, value, ok := splitVariable(variable)
		if ok && len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			found = append(found, configValue{key: name[len(prefix):], value: value, from: origin{variable: name}})
		}
	}
	return found
}

// dashed is the key npm makes of the rest of a variable's name.
func dashed(rest string) string {
	if strings.HasPrefix(rest, "//") {
		return rest
	}
	return strings.ToLower(rest[:1] + strings.ReplaceAll(rest[1:], "_", "-"))
}

// splitVariable splits NAME=value. A name is never empty, so the "=" searched
// for starts at the second byte - Windows keeps variables whose names begin
// with one.
func splitVariable(variable string) (string, string, bool) {
	if variable == "" {
		return "", "", false
	}
	at := strings.IndexByte(variable[1:], '=')
	if at < 0 {
		return "", "", false
	}
	return variable[:at+1], variable[at+2:], true
}

// keep files one key into a place if it is one this probe reads, after npm
// expands the variables in the key itself.
func (r configReading) keep(layer *configLayer, key string, value any, from origin) string {
	expanded, ok := expand(key, r.lookup)
	if !ok {
		return "the key " + key + " " + unsureExpansion
	}
	if decides(expanded) {
		layer.set(expanded, value, from)
	}
	return ""
}

// unsureExpansion ends the sentence of a value whose ${...} npm releases
// expand differently.
const unsureExpansion = "names a variable as ${NAME?}, which npm 12 expands and earlier releases keep as written"

// pathOf is parseField for a path - config/lib/parse-field.js of npm 12.2.3:
// trimmed, expanded, then a leading ~/ (or ~\ on Windows) taken from the home
// directory and anything else resolved against the directory npm starts in.
// The second answer is why there is no one path, and empty when there is.
func (r configReading) pathOf(key, raw string) (string, string) {
	text, ok := expand(jsTrim(raw), r.lookup)
	if !ok {
		return "", key + " " + unsureExpansion
	}
	return r.placed(key, text)
}

// placed is where a path already expanded leads: a leading ~/ (or ~\ on
// Windows) is the home directory, and a path that names no one place has a
// sentence instead.
func (r configReading) placed(key, text string) (string, string) {
	rest, tilde := strings.CutPrefix(text, "~/")
	if !tilde && r.platform == "windows" {
		rest, tilde = strings.CutPrefix(text, `~\`)
	}
	rooted := absolute(rest, r.platform) || strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, `\`)
	switch {
	case tilde && r.home == "":
		return "", fmt.Sprintf("%s is %q, and the directory %s reads ~ as is not known here", key, text, r.program)
	case tilde && rooted:
		return "", fmt.Sprintf("%s is %q, a path after ~ that this program does not follow", key, text)
	case tilde:
		return filepath.Join(r.home, rest), ""
	case absolute(text, r.platform):
		return filepath.Clean(text), ""
	}
	return "", fmt.Sprintf("%s is %q, which %s resolves against the directory it is started in", key, text, r.program)
}

// absolute says a path names one place whatever directory npm starts in, by
// the rules of the platform npm runs on: a drive and a separator, or a UNC
// path, on Windows, and a leading slash elsewhere.
func absolute(path, platform string) bool {
	p := filepath.ToSlash(path)
	if platform != "windows" {
		return strings.HasPrefix(p, "/")
	}
	drive := len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')
	return drive || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `\\`)
}

// readText reads one whole file through the guarded source.
func readText(source func(string) (io.ReadCloser, error), path string) (string, error) {
	reader, err := source(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(reader)
	return string(data), err
}

// variablesLookup reads one variable out of a list of NAME=value the way a
// process sees them: the first copy of a name, with its case folded on
// Windows, where a variable's name keeps no case.
func variablesLookup(variables []string, platform string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		for _, variable := range variables {
			have, value, ok := splitVariable(variable)
			if ok && (have == name || platform == "windows" && strings.EqualFold(have, name)) {
				return value, true
			}
		}
		return "", false
	}
}

// homeOf is the directory npm's ~ stands for - HOME when it is set and not
// empty, else os.homedir(), which on Windows is USERPROFILE (uv_os_homedir in
// libuv's src/win/util.c, read 2026-12-15 at
// https://github.com/libuv/libuv/blob/v1.x/src/win/util.c) and elsewhere the
// account's entry in the password database, which this program does not read.
// Empty when it is not known, or names no one place.
func homeOf(lookup func(string) (string, bool), platform string) string {
	home, _ := lookup("HOME")
	if home == "" && platform == "windows" {
		home, _ = lookup("USERPROFILE")
	}
	if !absolute(home, platform) {
		return ""
	}
	return home
}
