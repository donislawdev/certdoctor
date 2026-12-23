package node

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file finds out which yarn and which pnpm a typed command starts, and on
// which node - ADR177.
//
// NOTHING HERE IS RUN TO BE ASKED. A yarn or a pnpm asked for its version may
// first download the release a project or a setting names, and Corepack downloads
// one whenever it holds none, which would be a connection nobody asked this
// program for - inviolable rule 16. So the launcher is read as a file, and which
// release it starts is what package.json beside it says.

// starters walks PATH for yarn or pnpm the way a typed command looks for it: on
// Windows the .exe and then the .cmd, the order cmd.exe tries them in, elsewhere
// the bare name. The command and the runtime of its row share one name.
func (r managerRun) starters(name string, pathDirs []string) []launcher {
	names := []string{name}
	if r.env.Platform == "windows" {
		names = []string{name + ".exe", name + ".cmd"}
	}
	var found []launcher
	for _, path := range probe.Binaries(r.ports.Source, r.ports.Resolve, pathDirs, names...) {
		found = append(found, r.starterAt(name, path, pathDirs))
	}
	return found
}

func (r managerRun) starterAt(name, path string, pathDirs []string) launcher {
	switch {
	case r.env.Platform != "windows":
		return r.unixStarter(path, pathDirs)
	case strings.EqualFold(filepath.Ext(path), ".exe"):
		return launcher{path: path, why: path + " is a program rather than a script that starts one, so which " + name +
			" it is, and on which node it runs, is not known here"}
	}
	return r.windowsStarter(path, pathDirs)
}

// cmdTarget is the line of a .cmd launcher that starts something beside it with
// every argument passed on, in the two spellings of the launcher's directory.
//
// FOUR WRITERS, ONE SHAPE - each read 2026-12-21: cmd-shim, which npm writes a
// global package's launcher with (%dp0%), @zkochan/cmd-shim, which pnpm writes
// with, the shims Corepack 0.37.0 carries and yarn.cmd of yarn 1.22.22 (all
// %~dp0). What stands before the quoted path is what it is started with.
var cmdTarget = regexp.MustCompile(`(?m)^(.*?)"%(?:~dp0|dp0%)\\([^"%]+)" +%\*\r?$`)

// windowsStarter reads one yarn.cmd or pnpm.cmd.
func (r managerRun) windowsStarter(path string, pathDirs []string) launcher {
	l := launcher{path: path}
	text, err := probe.ReadText(r.ports.Source, path)
	if err != nil {
		l.why = fmt.Sprintf("%s could not be read (%v), so what it starts is not known", path, err)
		return l
	}
	target, runner := "", noRunner
	for _, line := range cmdTarget.FindAllStringSubmatch(text, -1) {
		if target != "" && target != line[2] {
			target = ""
			break
		}
		target, runner = line[2], max(runner, runnerIn(line[1], text))
	}
	if target == "" || runner == strangeRunner {
		l.why = path + " is not a launcher of a shape this program reads"
		return l
	}
	dir := filepath.Dir(path)
	l = r.packaged(l, filepath.Join(dir, strings.ReplaceAll(target, `\`, "/")))
	switch {
	case l.why != "" || l.native():
	case runner == noRunner:
		l.why = path + " starts " + l.pkg.Name + " " + l.pkg.Version + " without node, which is not a shape this program reads"
	case runner == nodeBeside:
		l.node = r.nodeFor(dir, pathDirs)
	default:
		l.node = r.firstNode(pathDirs)
	}
	return l
}

// runner is what a launcher's line starts its file with, the one that decides
// which node runs it last: a launcher with a line for the node beside it has
// another for when there is none.
type runner int

const (
	// noRunner - the file is a program of its own.
	noRunner runner = iota
	bareNode
	nodeBeside
	strangeRunner
)

// runnerIn reads what stands before the quoted path on one line.
func runnerIn(before, text string) runner {
	words := strings.Fields(before)
	last := ""
	if len(words) > 0 {
		last = strings.TrimPrefix(words[len(words)-1], "@")
	}
	switch last {
	case "", "&":
		return noRunner
	case "node":
		return bareNode
	case `"%~dp0\node.exe"`, `"%dp0%\node.exe"`:
		return nodeBeside
	case `"%_prog%"`:
		// cmd-shim sets _prog to node.exe beside the launcher, or to what the
		// file's first line names when there is none.
		if strings.Contains(text, `SET "_prog=node"`) {
			return nodeBeside
		}
	}
	return strangeRunner
}

// shTarget is the same line in a launcher written for a shell - yarn 1.22.22's
// bin/yarn, which the node image starts yarn through, and @zkochan/cmd-shim's,
// which pnpm writes a global package's launcher with.
var shTarget = regexp.MustCompile(`(?m)^\s*(?:exec|winpty) +(node|nodejs|"\$basedir/node") +"\$basedir/([^"$]+)" "\$@"\r?$`)

// unixStarter follows one yarn or pnpm on PATH elsewhere: a link to a script of
// its package, a shell script that starts one, or pnpm 12, a program of its own.
func (r managerRun) unixStarter(path string, pathDirs []string) launcher {
	script := probe.Resolved(r.ports.Resolve, path)
	l := r.packaged(launcher{path: path}, script)
	if l.native() {
		// NOT OPENED, because it is a program of tens of megabytes and nothing in
		// it is asked: the package beside it says which release it is.
		return l
	}
	text, err := probe.ReadText(r.ports.Source, script)
	if err != nil {
		l.why = fmt.Sprintf("%s could not be read (%v), so what it starts is not known", script, err)
		return l
	}
	if !strings.HasPrefix(text, "#!/bin/sh") {
		if l.why == "" {
			l.node, l.why = r.interpreterIn(script, text, pathDirs)
		}
		return l
	}
	return r.shellStarter(launcher{path: path}, script, text, pathDirs)
}

func (r managerRun) shellStarter(l launcher, script, text string, pathDirs []string) launcher {
	dir, target, beside := filepath.Dir(script), "", false
	for _, line := range shTarget.FindAllStringSubmatch(text, -1) {
		if target != "" && target != line[2] {
			target = ""
			break
		}
		target, beside = line[2], beside || strings.HasPrefix(line[1], `"`)
	}
	if target == "" {
		l.why = script + " is not a launcher of a shape this program reads"
		return l
	}
	l = r.packaged(l, filepath.Join(dir, target))
	switch {
	case l.why != "" || l.native():
	case beside:
		l.node = r.nodeFor(dir, pathDirs)
	default:
		l.node = r.firstNode(pathDirs)
	}
	return l
}

// packaged names the package a file belongs to: the one whose package.json is in
// the file's directory or in the one above it. Measured 2026-12-21 on every
// launcher this program reads - bin/yarn.js, bin/pnpm.cjs, bin/pnpm.mjs and
// dist/yarn.js stand one directory down, and pnpm 12's program beside it.
func (r managerRun) packaged(l launcher, file string) launcher {
	file = probe.Resolved(r.ports.Resolve, file)
	for _, dir := range []string{filepath.Dir(file), filepath.Dir(filepath.Dir(file))} {
		pkg, why, err := packageAt(r.reading, dir)
		switch {
		case errors.Is(err, fs.ErrNotExist), err == nil && pkg.Name == "":
			// A package.json that names no package only says how the scripts beside
			// it are read.
			continue
		case err != nil:
			l.why = fmt.Sprintf("%s could not be read (%v), so which release %s starts is not known",
				filepath.Join(dir, "package.json"), err, l.path)
		default:
			l.dir, l.pkg, l.why = dir, pkg, why
		}
		return l
	}
	l.why = l.path + " leads to " + file + ", and no package.json beside it says which release that is"
	return l
}

// native says this launcher starts a program that needs no node - pnpm 12, the
// first release that is one.
func (l launcher) native() bool {
	return l.why == "" && l.pkg.Name == "pnpm" && l.pkg.major >= 12
}
