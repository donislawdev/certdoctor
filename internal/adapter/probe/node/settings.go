package node

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is what the readings of yarn and pnpm share - ADR177. Each release
// line has a file of its own beside it, because no two of them agree on where
// their settings are or on which one wins.
//
// THE RULES ARE READ FROM EACH PROGRAM'S SOURCE AND MEASURED BESIDE IT with
// probe S45 on 2026-12-21, in Linux containers and on Windows with the same
// answers: yarn 1.22.22 and 4.19.0, pnpm 8.15.9, 9.15.9, 10.34.10, 11.29.1 and
// 12.30.1, each asked to fetch a package from a registry whose certificate only
// the setting under test could make it trust.
//
// ONE PLACE IS NOT FOLLOWED BY ANY OF THEM, AND THE DESCRIPTORS SAY SO: the
// files of the project, found from the directory a command is started in.

// The keys of npm's configuration read in more than one file here. yarn and pnpm
// read .npmrc under the same names.
const (
	// keyCAFile names the file of certificates that replaces Node's own list.
	keyCAFile = "cafile"
	// keyStrictSSL switches the check of the server's certificate off when false.
	keyStrictSSL = "strict-ssl"
	// keyUserConfig names the user's own .npmrc.
	keyUserConfig = "userconfig"
)

// as is the same machine read for yarn or pnpm. Their ~ is os.homedir(), where
// npm's is HOME first on every platform.
func (r configReading) as(program string) configReading {
	r.program, r.home = program, systemHome(r.lookup, r.platform)
	return r
}

// systemHome is os.homedir() of node - USERPROFILE on Windows and HOME elsewhere,
// uv_os_homedir in libuv's src/win/util.c and src/unix/core.c, read 2026-12-21 at
// https://github.com/libuv/libuv/tree/v1.x/src. Without HOME it is the account's
// entry in the password database, which this program does not read. Empty when it
// is not known, or names no one place.
func systemHome(lookup func(string) (string, bool), platform string) string {
	name := "HOME"
	if platform == "windows" {
		name = "USERPROFILE"
	}
	home, _ := lookup(name)
	if !absolute(home, platform) {
		return ""
	}
	return home
}

// homeless is why a program whose files are under the home directory cannot be
// read without one.
func (r configReading) homeless() string {
	return "the home directory " + r.program + " reads its settings from is not known here"
}

// fromTheStart is why a path that is not whole has no one answer.
func (r configReading) fromTheStart(what, text string) string {
	return fmt.Sprintf("%s is %q, which %s resolves against the directory it is started in", what, text, r.program)
}

// onePlace is why a variable naming a path cannot be followed, and empty when it
// names one place whatever directory the program is started in. A reader cleans
// the path it opens, as placed and under do.
func (r configReading) onePlace(variable, path string) string {
	if path == "" || absolute(path, r.platform) {
		return ""
	}
	return r.fromTheStart(variable, path)
}

// firstOf is the value the highest of these places holds for a key, the places
// given highest first.
func firstOf(key string, highestFirst ...configLayer) (configValue, bool) {
	for _, layer := range highestFirst {
		if v, named := layer.own(key); named {
			return v, true
		}
	}
	return configValue{key: key}, false
}

// placeholder is a ${...} this program fills: a variable's name, and a value to
// use instead of it when it is unset - or, after :-, when it is empty too.
var placeholder = regexp.MustCompile(`^([A-Za-z_]\w*)(?:(:?)-([^${}]+))?$`)

// filled is a value with every ${NAME} in it replaced. unset says one of them
// names a variable that is not set and gives nothing to use instead, which
// becomes empty here and stops yarn 1, yarn 4 and pnpm 10.
//
// WHAT THE PROGRAMS READ DIFFERENTLY IS NOT GUESSED: a reference after a
// backslash, one inside another and any other spelling have a sentence.
func (r configReading) filled(text string) (out string, unset bool, why string) {
	var b strings.Builder
	for {
		before, after, found := strings.Cut(text, "${")
		b.WriteString(before)
		if !found {
			return b.String(), unset, ""
		}
		inside, rest, closed := strings.Cut(after, "}")
		parts := placeholder.FindStringSubmatch(inside)
		if !closed || parts == nil || strings.HasSuffix(before, `\`) {
			return "", false, "it writes a variable in a form this program does not follow, ${" + inside
		}
		value, set := r.lookup(parts[1])
		switch {
		case parts[3] != "" && r.wholeNames:
			value, set = "", false
		case parts[3] != "" && (!set || value == "" && parts[2] == ":"):
			value, set = parts[3], true
		}
		unset = unset || !set
		b.WriteString(value)
		text = rest
	}
}

// under is where a path in a file leads when the program resolves it against
// the directory that file is in.
func (r configReading) under(dir, key, text string) (string, string) {
	slashed := strings.ReplaceAll(text, `\`, "/")
	switch {
	case absolute(text, r.platform):
		return filepath.Clean(text), ""
	case r.platform == "windows" && (strings.HasPrefix(slashed, "/") || strings.Contains(slashed, ":")):
		return "", fmt.Sprintf("%s is %q, a Windows path this program does not follow", key, text)
	}
	return filepath.Join(dir, text), ""
}

// written is the list a ca value holds, for the programs that hand it to node as
// it stands: text is one entry, a list keeps its entries, and an empty value is
// no list at all.
func (r configReading) written(v configValue) (*givenList, string) {
	var entries []any
	switch value := v.value.(type) {
	case nil:
		return nil, ""
	case bool:
		if !value {
			return nil, ""
		}
		entries = []any{value}
	case string:
		if value == "" {
			return nil, ""
		}
		entries = []any{value}
	case []any:
		entries = value
	default:
		entries = []any{value}
	}
	if v.from.variable != "" {
		return nil, r.carriedBy(v.from.variable)
	}
	var bundle []byte
	for _, entry := range entries {
		text, isText := entry.(string)
		if !isText {
			return nil, v.said() + " holds an entry that is not text, and what " + r.program +
				" makes of it is not known"
		}
		bundle = append(bundle, blocksOf(text)...)
	}
	return &givenList{pem: bundle, from: v.from, key: "ca"}, ""
}

// fromFile is the list in a file a setting names.
func fromFile(path, text string, v configValue) *givenList {
	return &givenList{pem: []byte(text), file: path, from: v.from, key: v.key}
}

// notAPath is why a cafile that holds something other than text is not followed.
func (r configReading) notAPath(v configValue) string {
	return v.said() + " is not a path, and what " + r.program + " makes of it is not known"
}

// offBy is a check turned off by this value.
func offBy(v configValue, as string) trustSettings {
	off := &report.VerificationOff{Setting: v.key, File: v.from.file}
	if v.from.variable != "" {
		off = &report.VerificationOff{Setting: v.from.variable}
	}
	return trustSettings{off: off, offAs: as}
}

// ofItsOwn says a key gives one registry a list of its own, and that this
// registry is the host the run is about - //host[:port]/path/:cafile and :ca,
// which pnpm reads and which replace the list for every other registry.
func ofItsOwn(key string, target probe.Target) bool {
	rest, scoped := strings.CutPrefix(key, "//")
	if !scoped || !strings.HasSuffix(key, ":cafile") && !strings.HasSuffix(key, ":ca") {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	asked, err := url.Parse(target.URL)
	return err == nil && strings.EqualFold(portless(host), portless(asked.Host))
}

// portless is a host without the port https has anyway.
func portless(host string) string { return strings.TrimSuffix(host, ":443") }

// perRegistry is why a run about this host cannot be answered: the first of
// these places to give it a list of its own.
func (r configReading) perRegistry(target probe.Target, layers ...configLayer) string {
	for _, layer := range layers {
		for _, v := range layer {
			if ofItsOwn(v.key, target) {
				return fmt.Sprintf("%s gives this host certificates of its own, which %s uses in place of every other "+
					"list, and this program does not judge them", v.said(), r.program)
			}
		}
	}
	return ""
}
