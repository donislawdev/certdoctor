package probe

import (
	"io"
	"path/filepath"
	"strings"
)

// This file is what the probes that read another program's settings share: a
// whole file as text, a variable the way a process sees it, and whether a path
// names one place.

// ReadText reads one whole file through the guarded source.
func ReadText(source func(string) (io.ReadCloser, error), path string) (string, error) {
	reader, err := source(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(reader)
	return string(data), err
}

// SplitVariable splits NAME=value. A name is never empty, so the "=" searched
// for starts at the second byte - Windows keeps variables whose names begin
// with one.
func SplitVariable(variable string) (name, value string, ok bool) {
	if variable == "" {
		return "", "", false
	}
	at := strings.IndexByte(variable[1:], '=')
	if at < 0 {
		return "", "", false
	}
	return variable[:at+1], variable[at+2:], true
}

// VariablesLookup reads one variable out of a list of NAME=value the way a
// process sees them: the first copy of a name, with its case folded on
// Windows, where a variable's name keeps no case.
func VariablesLookup(variables []string, platform string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		for _, variable := range variables {
			have, value, ok := SplitVariable(variable)
			if ok && (have == name || platform == "windows" && strings.EqualFold(have, name)) {
				return value, true
			}
		}
		return "", false
	}
}

// NamesOnePlace says a path names one place whatever directory a program starts
// in, by the rules of the platform it runs on: a drive and a separator, or a UNC
// path, on Windows, and a leading slash elsewhere.
func NamesOnePlace(path, platform string) bool {
	p := filepath.ToSlash(path)
	if platform != "windows" {
		return strings.HasPrefix(p, "/")
	}
	drive := len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')
	return drive || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `\\`)
}

// AccountHome is the home directory of the account as node and Python find it:
// USERPROFILE on Windows and HOME elsewhere - uv_os_homedir in libuv's
// src/win/util.c and src/unix/core.c, read 2026-12-21 at
// https://github.com/libuv/libuv/tree/v1.x/src, and expanduser in Lib/ntpath.py
// and Lib/posixpath.py of CPython's 3.14 branch, read 2026-12-23. Without HOME
// both ask the password database, which this program does not read. Empty when it
// is not known, or names no one place.
func AccountHome(lookup func(string) (string, bool), platform string) string {
	name := "HOME"
	if platform == "windows" {
		name = "USERPROFILE"
	}
	home, _ := lookup(name)
	if !NamesOnePlace(home, platform) {
		return ""
	}
	return home
}
