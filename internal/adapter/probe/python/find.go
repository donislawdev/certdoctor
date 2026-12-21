package python

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"path/filepath"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/fanout"
)

// interpreter is one Python this machine runs when a person types one of the
// commands, with the commands that reach it and what it said when asked.
type interpreter struct {
	// path is what is started - the first spelling found.
	path string
	// selectedBy is PATH, then each command whose first hit on PATH leads here.
	selectedBy []string
	// reply is the answer, and why the sentence a row says when there is none.
	reply answer
	why   string
}

// step is one hit on PATH as the walk met it: the command it is a hit of,
// whether it is that command's first hit, and the interpreter it leads to under
// the key it is told apart by. An app execution alias has neither until it is
// asked, since what it starts is learned only from its answer.
type step struct {
	command string
	first   bool
	alias   bool
	hit     probe.Hit
	in      interpreter
	key     string
}

// commands are the four names a person types, as they sit on disk here. pip
// and pip3 lead to an interpreter as well, and one reached only through them -
// a pip on PATH whose Python is not - still gets its row - ADR112 part 1.
func commands(platform string) []string {
	if platform == "windows" {
		return []string{"python.exe", "python3.exe", "pip.exe", "pip3.exe"}
	}
	return []string{"python", "python3", "pip", "pip3"}
}

// interpreters walks PATH once and returns every interpreter the four commands
// lead to, each once, in the order PATH reaches them, each with its answer.
//
// ONE INTERPRETER IS ONE ROW, NOT ONE FILE - ADR112 part 1, decided by the owner.
// Measured with probe S28 on the owner's machine: six spellings on PATH lead to
// one interpreter through the Python install manager's aliases, and a pip on
// PATH can belong to another Python than the python beside it. So every hit is
// followed to the interpreter it starts, structurally and without running it.
//
// A COMMAND IS CREDITED ONLY TO WHAT IT RUNS: the first hit of each name on PATH.
// A later hit is shadowed - a person typing the command never reaches it - so its
// interpreter keeps the row and not the name. A first hit this cannot follow
// still takes the name, so no later hit claims it.
//
// A SHADOWED ALIAS OF A PACKAGE ALREADY STARTED IS NOT STARTED - OBS191, the
// cheaper variant the owner chose. Each alias is a process, and the probe has
// ten seconds: a hit nobody reaches by typing takes no name, so all it could add
// is a runtime only it leads to, and an alias of the same package has already
// said which runtime that package starts. The same rule skips an alias met a
// second time through a directory PATH lists twice.
//
// THE WALK STARTS NOTHING, AND THEN EVERY INTERPRETER IS ASKED AT ONCE - OBS265
// and OBS266. Measured on Windows Server 2025 with this program's binary: the
// Python install manager's alias hung in CreateProcess, and asked as the walk
// met it, it held the probe past its time, so a Python 3.14 standing before it
// on PATH was asked with no time left. And measured with probe S44 on the
// owner's machine 2026-12-21: one ask took 0.4 s at rest and about 4 s with
// every core busy, so two Pythons asked in turn took 9.1 s of the layer's ten,
// and 4.2 s asked together. Asked in turn, the last one got what the others
// left. The price is one start more where a file and an alias lead to one
// interpreter, as on the owner's machine, since the alias says where it leads
// only when asked.
func (m machine) interpreters(ctx context.Context, pathDirs []string) ([]interpreter, error) {
	steps := m.walk(pathDirs)
	if err := m.askAll(ctx, steps); err != nil {
		return nil, err
	}
	return gathered(steps), nil
}

// walk is every hit on PATH that leads to an interpreter, or may once asked, in
// the order PATH reaches it. It reads the disk and starts nothing.
func (m machine) walk(pathDirs []string) []step {
	var steps []step
	typed := map[string]bool{}
	started := map[string]bool{}
	for _, hit := range probe.OnPathOrAliases(m.source, m.alias, pathDirs, commands(m.platform)...) {
		command := strings.TrimSuffix(hit.Name, ".exe")
		first := !typed[command]
		typed[command] = true
		pkg := strings.ToLower(hit.Package)
		switch {
		case pkg != "" && !first && started[pkg]:
			// Shadowed, and an alias of its package is started already.
		case startable(hit):
			started[pkg] = true
			steps = append(steps, step{command: command, first: first, alias: true, hit: hit})
		case pkg == "":
			if target := leadsTo(m.source, pathDirs, m.platform, hit); target != "" {
				steps = append(steps, step{command: command, first: first, in: interpreter{path: target},
					key: identity(m.source, m.resolve, target)})
			}
		}
	}
	return steps
}

// askAll asks every interpreter the walk found and hands each answer to the
// steps it belongs to: one on disk once however many hits lead to it, and every
// alias apart, since it says where it leads only when asked.
//
// SIDE BY SIDE THROUGH fanout.Within, AND IT WAITS FOR EVERY ASK. Each start is
// bounded by the runner already, which stops waiting a little past the layer's
// time (ADR171), so the stop handed to Within is never done and every slot is
// answered. Within rather than Over for its window: a start that never returns
// holds one of fanout.AtOnce places, not the start of every ask after it. What
// comes back as an error is a panic in an ask, and the probe hands it to L5 as
// its own.
func (m machine) askAll(ctx context.Context, steps []step) error {
	order := askOrder(steps)
	answered, _, err := fanout.Within(context.WithoutCancel(ctx), len(order), func(j int) step {
		s := steps[order[j]]
		if s.alias {
			s.in, s.key = m.appAlias(ctx, s.hit)
		} else {
			s.in.reply, s.in.why = ask(ctx, m.run, s.in.path)
		}
		return s
	})
	if err != nil {
		return err
	}
	said := map[string]interpreter{}
	for j, i := range order {
		steps[i] = answered[j]
		if !steps[i].alias {
			said[steps[i].key] = steps[i].in
		}
	}
	for i := range steps {
		if !steps[i].alias {
			steps[i].in.reply, steps[i].in.why = said[steps[i].key].reply, said[steps[i].key].why
		}
	}
	return nil
}

// askOrder is the steps to ask, by index: each interpreter on disk once, at the
// first hit that leads to it, in the order PATH reaches them, and then every
// alias - so past fanout.AtOnce an alias, which may never come back from the
// system (OBS265), waits behind the files and not they behind it.
func askOrder(steps []step) []int {
	var files, aliases []int
	asked := map[string]bool{}
	for i, s := range steps {
		switch {
		case s.alias:
			aliases = append(aliases, i)
		case !asked[s.key]:
			asked[s.key] = true
			files = append(files, i)
		}
	}
	return append(files, aliases...)
}

// gathered is one interpreter per key, in the order PATH first reaches each,
// with the path and the answer of the hit that reached it first and every
// command whose first hit leads to it.
func gathered(steps []step) []interpreter {
	var found []interpreter
	at := map[string]int{}
	for _, s := range steps {
		i, known := at[s.key]
		if !known {
			i = len(found)
			at[s.key] = i
			s.in.selectedBy = []string{"PATH"}
			found = append(found, s.in)
		}
		if s.first {
			found[i].selectedBy = append(found[i].selectedBy, s.command)
		}
	}
	return found
}

// storeStandIn is the package behind the python and python3 a Windows with no
// Python has: App Installer's PythonRedirector - the manifest of App Installer
// 1.29.380.0, read on the owner's machine 2026-10-21, declares both aliases for
// it, and lets an installed Python take them over.
const storeStandIn = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"

// startable says an app execution alias is started to learn which interpreter
// it is - ADR112.
//
// THE STORE'S STAND-IN IS NOT STARTED: on every run it would give a row for a
// Python that is not there, and what it does with arguments is known only from
// forums - ADR112. Nor is an alias of pip, which starts pip and would hand the
// script's arguments to pip's code - ADR112 part 6. Both still take the name,
// because a person typing it reaches them and nothing later on PATH. Python from
// the Microsoft Store was not measured.
func startable(hit probe.Hit) bool {
	return hit.Package != "" && !strings.EqualFold(hit.Package, storeStandIn) && strings.HasPrefix(hit.Name, "python")
}

// appAlias is the interpreter an app execution alias starts - ADR112, decided by
// the owner 2026-10-21.
//
// WHAT AN ALIAS STARTS CANNOT BE READ OFF THE DISK, so the interpreter is asked
// and names itself in sys.executable. The alias names a file inside the package
// behind it, and for the Python install manager that file is the manager's own
// launcher, which starts whichever runtime is its default - measured with probe
// S28 on the owner's machine: python.exe of PythonManager 26.4 named its own
// python.exe, and started pythoncore-3.15-64. An alias that gives no answer, or
// no absolute path, is told apart by its package, so the aliases of one package
// that says nothing are one row and not one per name.
func (m machine) appAlias(ctx context.Context, hit probe.Hit) (interpreter, string) {
	a, why := ask(ctx, m.run, hit.Path)
	in := interpreter{path: hit.Path, reply: a, why: why}
	if why != "" || !filepath.IsAbs(a.Executable) {
		return in, "\x00" + strings.ToLower(hit.Package)
	}
	in.path = a.Executable
	return in, identity(m.source, m.resolve, a.Executable)
}

// leadsTo is the interpreter one hit starts, or the empty string when that
// cannot be read off the disk.
//
// THE PYTHON INSTALL MANAGER'S ALIASES COME FIRST, on Windows, whatever their
// name: each one is the same small launcher, and the interpreter it starts is
// written beside it in <name>.__target__ - measured with probe S28 on the
// owner's machine, Python install manager 26.4, where python.exe, pip.exe and
// their kin in %LOCALAPPDATA%\Python\bin all named pythoncore-3.15-64.
func leadsTo(source file.Source, pathDirs []string, platform string, hit probe.Hit) string {
	var target string
	if platform == "windows" {
		target = aliasTarget(source, hit.Path)
	}
	switch {
	case target != "":
	case strings.HasPrefix(hit.Name, "python"):
		target = hit.Path
	case platform == "windows":
		target = launcherTarget(source, hit.Path)
	default:
		target = scriptTarget(source, pathDirs, hit.Path)
	}
	// AN INTERPRETER IS STARTED BY ITS ABSOLUTE PATH OR NOT AT ALL - ADR49. A
	// relative entry on PATH, or a script naming a relative interpreter, names a
	// file that depends on where somebody stands.
	if !filepath.IsAbs(target) || !probe.Readable(source, target) {
		return ""
	}
	return target
}

// aliasTarget reads <path>.__target__, or returns the empty string.
func aliasTarget(source file.Source, path string) string {
	data, err := head(source, path+".__target__", 4096)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// identity is what two interpreters are told apart by: the file each one really
// is, and the virtual environment it starts in.
//
// A VIRTUAL ENVIRONMENT IS A LINK TO THE PYTHON IT WAS MADE FROM, and a different
// environment all the same - its own site-packages, its own pip. CPython knows
// one by a pyvenv.cfg in the parent of the directory it was started from, or else
// in that directory, and it looks before following any link - Modules/getpath.py
// of CPython 3.15, read 2026-10-21 at
// https://github.com/python/cpython/blob/3.15/Modules/getpath.py - so the same
// is asked here, of the path as PATH spelled it.
func identity(source file.Source, resolve file.Resolve, path string) string {
	return probe.IdentityKey(resolve, path) + "\x00" + environmentOf(source, path)
}

// environmentOf is the directory holding the pyvenv.cfg this interpreter would
// find, folded the way PathKey folds it, or the empty string.
func environmentOf(source file.Source, path string) string {
	dir := filepath.Dir(path)
	for _, candidate := range []string{filepath.Dir(dir), dir} {
		if reader, err := source(filepath.Join(candidate, "pyvenv.cfg")); err == nil {
			_ = reader.Close()
			return probe.PathKey(candidate)
		}
	}
	return ""
}

// scriptTarget is the interpreter the first line of a pip script names.
//
// THREE SHAPES, each measured or read rather than guessed. "#!/usr/bin/python3"
// and Fedora's "#! /usr/bin/python3 -P", measured with probe S28 - the first word
// is the interpreter and the rest are its options. "#!/usr/bin/env python3" asks
// PATH, so PATH is asked here the same way. And a path too long for a kernel, or
// holding a space, is written by the installer as "#!/bin/sh" with an exec of
// the interpreter on the next line, in double quotes when it holds a space -
// _build_shebang in distlib/scripts.py of distlib 0.4.2, the copy pip vendors,
// read 2026-10-21 on the owner's machine in pip/_vendor/distlib of Python 3.13.
func scriptTarget(source file.Source, pathDirs []string, path string) string {
	data, err := head(source, path, 4096)
	if err != nil {
		return ""
	}
	lines := bufio.NewScanner(bytes.NewReader(data))
	if !lines.Scan() {
		return ""
	}
	first, ok := strings.CutPrefix(lines.Text(), "#!")
	if !ok {
		return ""
	}
	command := firstWord(strings.TrimSpace(first))
	switch {
	case command == "/bin/sh" && lines.Scan():
		exec, found := strings.CutPrefix(lines.Text(), "'''exec' ")
		if !found {
			return ""
		}
		return firstWord(exec)
	case filepath.Base(command) == "env":
		name := firstWord(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(first), command)))
		if hits := probe.OnPath(source, pathDirs, name); name != "" && len(hits) > 0 {
			return hits[0].Path
		}
		return ""
	}
	return command
}

// launcherTarget is the interpreter a pip.exe written by pip's installer starts.
//
// THE LAUNCHER CARRIES ITS SCRIPT AS A ZIP ARCHIVE APPENDED TO ITSELF, and the
// line starting the interpreter sits right before that archive - measured with
// probe S28 and again 2026-10-21 on the four pip.exe on the owner's machine, for
// Python 3.10, 3.12, 3.13 and 3.15: "#!C:\Python313\python.exe" and, for a path
// with a space, the path in double quotes. The launcher's own code holds "#!" as
// well, so the line is looked for before the archive and nowhere else. Where the
// archive starts is in its end record - the offset and the size of the central
// directory, APPNOTE.TXT 4.3.16 of the ZIP specification, read 2026-10-21 at
// https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
func launcherTarget(source file.Source, path string) string {
	data, err := head(source, path, launcherLimit)
	if err != nil {
		return ""
	}
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	if end < 0 || end+20 > len(data) {
		return ""
	}
	size := int64(binary.LittleEndian.Uint32(data[end+12:]))
	offset := int64(binary.LittleEndian.Uint32(data[end+16:]))
	// Both counts are unsigned, so the archive can only start too early.
	archive := int64(end) - size - offset
	if archive < 0 {
		return ""
	}
	line := bytes.LastIndex(data[:archive], []byte("#!"))
	if line < 0 {
		return ""
	}
	command, _, _ := strings.Cut(string(data[line+2:archive]), "\n")
	return firstWord(strings.TrimSpace(strings.TrimSuffix(command, "\r")))
}

// launcherLimit bounds what is read of a launcher. pip's are about 108 kB -
// measured on the four above - so a file past this is not one.
const launcherLimit = 4 << 20

// firstWord is a command's first word: what a pair of double quotes holds, or
// everything up to the first space or tab.
func firstWord(s string) string {
	if rest, quoted := strings.CutPrefix(s, `"`); quoted {
		word, _, _ := strings.Cut(rest, `"`)
		return word
	}
	word, _, _ := strings.Cut(s, " ")
	word, _, _ = strings.Cut(word, "\t")
	return word
}

// head reads at most limit bytes of a file through the guarded port.
func head(source file.Source, path string, limit int64) ([]byte, error) {
	reader, err := source(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	return io.ReadAll(io.LimitReader(reader, limit))
}
