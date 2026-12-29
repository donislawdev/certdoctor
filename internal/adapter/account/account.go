// Package account is what a run of the command line is given as its
// environment by a program that stays open while it is changed (ADR188): the
// window, and the server for AI assistants (ADR195).
//
// A program gets its variables once, when it starts. The repair the report
// prints for Windows is often a setx command, which changes the variables
// Windows keeps for the account and so reaches only what is started later. A
// window open at the time would run the diagnosis again with the values from
// before the repair and say that nothing changed. So the window reads the
// account's variables when it opens and again before every run, and hands the
// command line what changed in between. It writes none of them, and its own
// stay as they were.
//
// ONLY WHAT CHANGED, NOT ALL THE ACCOUNT HAS. A window started from a terminal
// has that terminal's variables, and so do the programs a person runs there,
// which are the ones the report is about.
package account

import (
	"maps"
	"slices"
	"strings"
)

// variable is one environment variable.
type variable struct{ name, value string }

// Variables is a set of them, each under its name in capitals: Windows takes a
// name in any spelling for the same variable.
type Variables map[string]variable

func (v Variables) put(name, value string) { v[strings.ToUpper(name)] = variable{name, value} }

// agree is whether both sets hold the same under key, nothing included.
func (v Variables) agree(other Variables, key string) bool {
	a, there := v[key]
	b, too := other[key]
	return there == too && a.value == b.value
}

// Of is the variables among the entries of an environment.
func Of(entries []string) Variables {
	all := Variables{}
	for _, entry := range entries {
		if name, value, ok := split(entry); ok {
			all.put(name, value)
		}
	}
	return all
}

// searchPath is the variable that lists the folders programs are looked for in.
const searchPath = "PATH"

// Account is the variables the system keeps for the account this program runs
// as: how to read them, and what they were when it started.
type Account struct {
	read func() (Variables, error)
	then Variables
	err  error
}

// Open reads the variables for the first time.
func Open(read func() (Variables, error)) Account {
	then, err := read()
	return Account{read: read, then: then, err: err}
}

// Environment is what a run is given: own, the window's variables, with what
// the account's have become since the window opened. old says that a value from
// before a change may still be among them.
func (a Account) Environment(own []string) (env []string, old bool) {
	now, err := a.read()
	if a.err != nil || err != nil {
		return own, true
	}
	return withChanges(own, a.then, now)
}

// withChanges is own with every variable that is another one in now than in
// then. left says there was one it did not take, because own holds a value for
// it that did not come from the account: whatever started the window had set
// it, and that program's word goes before the account's.
func withChanges(own []string, then, now Variables) (env []string, left bool) {
	had := Of(own)
	either := Variables{}
	maps.Copy(either, then)
	maps.Copy(either, now)
	replaced := map[string]bool{}
	var given []string
	for _, key := range slices.Sorted(maps.Keys(either)) {
		v, there := now[key]
		switch {
		case then.agree(now, key), had.agree(now, key):
			continue
		case key == searchPath:
			v = variable{either[key].name, withFolders(had[key].value, then[key].value, v.value)}
			there = true
		case !had.agree(then, key):
			left = true
			continue
		}
		replaced[key] = true
		if there {
			given = append(given, v.name+"="+v.value)
		}
	}
	for _, entry := range own {
		if name, _, ok := split(entry); !ok || !replaced[strings.ToUpper(name)] {
			env = append(env, entry)
		}
	}
	return append(env, given...), left
}

// withFolders is own, the window's search path, with the folders that came into
// the account's since then, each behind the one it follows there, and without
// the ones that left it.
//
// FOLDER BY FOLDER, WHERE ANY OTHER VARIABLE IS TAKEN WHOLE OR NOT AT ALL. The
// window's search path is seldom the account's as the registry holds it: a
// terminal adds to it, and Windows leaves out some folders it holds twice, by a
// rule it does not document (measured 2026-12-24 with probe S50: 94 in the
// registry, 92 given to a new program). So the two would not agree, and a
// program installed since the window opened would stay out of every report.
func withFolders(own, then, now string) string {
	was, is := folders(then), folders(now)
	kept := slices.DeleteFunc(folders(own), func(f string) bool { return slices.Contains(was, f) && !slices.Contains(is, f) })
	for i, f := range is {
		if slices.Contains(was, f) || slices.Contains(kept, f) {
			continue
		}
		at := 0
		if i > 0 {
			// Not found is one before the first, and then it goes to the end.
			if at = slices.Index(kept, is[i-1]) + 1; at == 0 {
				at = len(kept)
			}
		}
		kept = slices.Insert(kept, at, f)
	}
	return strings.Join(kept, ";")
}

// folders is the folders of a search path.
func folders(path string) []string {
	return slices.DeleteFunc(strings.Split(path, ";"), func(f string) bool { return f == "" })
}

// split is the name and the value of one entry of an environment. The sign
// between them is looked for from the second character on, because Windows
// keeps the current folder of a drive under a name that starts with one.
func split(entry string) (name, value string, ok bool) {
	if entry == "" {
		return "", "", false
	}
	name, value, ok = strings.Cut(entry[1:], "=")
	return entry[:1] + name, value, ok
}
