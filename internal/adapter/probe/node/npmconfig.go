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
var npmKeys = []string{"ca", "cafile", "strict-ssl", "prefix", "userconfig", "globalconfig"}

// decides says a key is one of them.
func decides(key string) bool { return slices.Contains(npmKeys, key) }

// npmFrom is where one value came from: a configuration file, or a variable.
// Both are empty for npm's own defaults.
type npmFrom struct {
	file     string
	variable string
}

// where names a place in a sentence.
func (f npmFrom) where() string {
	switch {
	case f.variable != "":
		return f.variable
	case f.file != "":
		return f.file
	}
	return "npm's defaults"
}

// npmValue is one key of one place, with the value npm's parser left it.
type npmValue struct {
	key   string
	value any
	from  npmFrom
}

// npmLayer is one place, its keys in the order npm counts them.
type npmLayer []npmValue

// set files a key the way a JavaScript object does: a key already there takes
// the new value in its old place.
func (l *npmLayer) set(key string, value any, from npmFrom) {
	for i := range *l {
		if (*l)[i].key == key {
			(*l)[i].value, (*l)[i].from = value, from
			return
		}
	}
	*l = append(*l, npmValue{key: key, value: value, from: from})
}

// own is the value this place holds for a key, if it holds one.
func (l npmLayer) own(key string) (npmValue, bool) {
	for _, v := range l {
		if v.key == key {
			return v, true
		}
	}
	return npmValue{}, false
}

// highestFirst turns the places, kept lowest first, round for a lookup - npm's
// get walks from the highest place down.
func highestFirst(layers []npmLayer) []npmLayer {
	reversed := slices.Clone(layers)
	slices.Reverse(reversed)
	return reversed
}

// npmReading is what npm's reading of its configuration depends on beside the
// files: the variables, the home directory a leading ~ stands for, the
// platform, and the ports files are read and links resolved through.
type npmReading struct {
	source    func(string) (io.ReadCloser, error)
	resolve   func(string) (string, error)
	variables []string
	lookup    func(string) (string, bool)
	home      string
	platform  string
}

// newNpmReading reads what it needs of the environment once.
func newNpmReading(ports probe.Ports, env Environment) npmReading {
	lookup := variablesLookup(env.Variables, env.Platform)
	return npmReading{source: ports.Source, resolve: ports.Resolve, variables: env.Variables, lookup: lookup,
		home: homeOf(lookup, env.Platform), platform: env.Platform}
}

// npmLayers is the five places of one npm package running on one node, lowest
// first. The second answer is why this program cannot say what that npm reads.
func (r npmReading) npmLayers(npmDir, node string) ([]npmLayer, string) {
	defaults := npmLayer{}
	defaults.set("ca", nil, npmFrom{})
	defaults.set("strict-ssl", true, npmFrom{})
	defaults.set("prefix", r.globalPrefix(node), npmFrom{})
	defaults.set("userconfig", "~/.npmrc", npmFrom{})
	builtin, why := r.fileLayer(filepath.Join(npmDir, "npmrc"))
	if why != "" {
		return nil, why
	}
	env, why := r.environmentLayer()
	if why != "" {
		return nil, why
	}
	userFile, why := r.pathFrom("userconfig", env, builtin, defaults)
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
	return []npmLayer{defaults, builtin, global, user, env}, ""
}

// globalPrefix is npm's default prefix: PREFIX when it is set, else on Windows
// the directory node is in and elsewhere the one above it, under DESTDIR when
// that is set - loadGlobalPrefix in config/lib/index.js. Node's own path is
// the one it was started by on Windows and the file it really is elsewhere -
// process.execPath, from uv_exepath in libuv's src/win/util.c and
// src/unix/linux.c, read 2026-12-15 at https://github.com/libuv/libuv/tree/v1.x/src
func (r npmReading) globalPrefix(node string) string {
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
func (r npmReading) globalFile(env, user, builtin, defaults npmLayer) (string, string) {
	for _, layer := range []npmLayer{env, user, builtin} {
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
func (r npmReading) pathFrom(key string, highestFirst ...npmLayer) (string, string) {
	v := npmValue{key: key}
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
func (r npmReading) fileLayer(path string) (npmLayer, string) {
	text, err := readText(r.source, path)
	var notRegular *file.NotRegular
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission),
		errors.As(err, &notRegular) && notRegular.Mode.IsDir():
		return npmLayer{}, ""
	case err != nil:
		return nil, fmt.Sprintf("%s could not be read by this program (%v), so what npm reads from it is unknown",
			path, err)
	}
	top, why := decodeIni(text)
	if why != "" {
		return nil, path + ": " + why
	}
	layer := npmLayer{}
	for _, e := range top.entries {
		if why := r.keep(&layer, e.key, e.value, npmFrom{file: path}); why != "" {
			return nil, path + ": " + why
		}
	}
	return layer, ""
}

// environmentLayer is loadEnv: every variable whose name starts with
// npm_config_ in any case and whose value is not empty, the rest of the name in
// lower case with each _ after its first character turned into - , except a
// name starting with //, which stays as it is.
func (r npmReading) environmentLayer() (npmLayer, string) {
	layer := npmLayer{}
	const prefix = "npm_config_"
	for _, variable := range r.variables {
		name, value, ok := splitVariable(variable)
		if !ok || value == "" || len(name) <= len(prefix) || !strings.EqualFold(name[:len(prefix)], prefix) {
			continue
		}
		key := name[len(prefix):]
		if !strings.HasPrefix(key, "//") {
			key = strings.ToLower(key[:1] + strings.ReplaceAll(key[1:], "_", "-"))
		}
		if why := r.keep(&layer, key, value, npmFrom{variable: name}); why != "" {
			return nil, why
		}
	}
	return layer, ""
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
func (r npmReading) keep(layer *npmLayer, key string, value any, from npmFrom) string {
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
func (r npmReading) pathOf(key, raw string) (string, string) {
	text, ok := expand(jsTrim(raw), r.lookup)
	if !ok {
		return "", key + " " + unsureExpansion
	}
	rest, tilde := strings.CutPrefix(text, "~/")
	if !tilde && r.platform == "windows" {
		rest, tilde = strings.CutPrefix(text, `~\`)
	}
	rooted := absolute(rest, r.platform) || strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, `\`)
	switch {
	case tilde && r.home == "":
		return "", fmt.Sprintf("%s is %q, and the directory npm reads ~ as is not known here", key, text)
	case tilde && rooted:
		return "", fmt.Sprintf("%s is %q, a path after ~ that this program does not follow", key, text)
	case tilde:
		return filepath.Join(r.home, rest), ""
	case absolute(text, r.platform):
		return filepath.Clean(text), ""
	}
	return "", fmt.Sprintf("%s is %q, which npm resolves against the directory it is started in", key, text)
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
