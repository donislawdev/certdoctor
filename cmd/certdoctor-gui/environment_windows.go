//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// machineKey and accountKey are where Windows keeps the variables it gives a
// new program, the machine's and each account's, both named by "Win32_Environment
// class" at https://learn.microsoft.com/windows/win32/cimwin32prov/win32-environment
// (read 2026-12-24).
const (
	machineKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	accountKey = `Environment`
)

// accountVariables is what Windows would give a program started now for the
// account the window runs as.
//
// READ FROM THE REGISTRY AND NOT ASKED OF CreateEnvironmentBlock, which answers
// nearly the same in one call. That one also works out the variables of the
// logon - the home folder and the domain among them - and its documentation
// does not say where it looks for them, so on a computer in a domain it may ask
// a server. The two keys are on this computer, and this program connects
// nowhere it was not pointed at.
//
// Through golang.org/x/sys/windows/registry, because the standard library has
// no call that lists the values of a key - the owner's decision (ADR188). What
// this file may use of that package is held to reading by a guard
// (internal/guard/registry_test.go).
func accountVariables() (variables, error) {
	machine, err := keptUnder(registry.LOCAL_MACHINE, machineKey)
	if err != nil {
		return nil, err
	}
	user, err := keptUnder(registry.CURRENT_USER, accountKey)
	if err != nil {
		return nil, err
	}
	return together(machine, user, variablesOf(os.Environ())), nil
}

// kept is a variable as the registry holds it. expands says that its value may
// name other variables, as %NAME%.
type kept struct {
	name, value string
	expands     bool
}

// together is the variables of a new program: the machine's, and then the
// account's in their place. known is what a value may name besides them - the
// folder of the account, say, which no key holds.
//
// Three rules, each compared with what Windows itself gives a program in the
// test beside this file and on Windows Server 2025 with probe S50 (2026-12-24):
//
//   - of the search path a program is given both, the machine's first, and of
//     any other the account's alone - about_PSModulePath at
//     https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_psmodulepath
//     (read 2026-12-24)
//   - a value that is empty is no variable, and the account's empty one takes
//     the machine's away
//   - a value that names another is written out after the ones that do not
func together(machine, user []kept, known variables) variables {
	all := variables{}
	for _, list := range [][]kept{machine, user} {
		for _, k := range plainFirst(list) {
			all.take(k, known)
		}
	}
	return all
}

// plainFirst is list with the values that may name another behind the rest.
func plainFirst(list []kept) []kept {
	ordered := slices.DeleteFunc(slices.Clone(list), func(k kept) bool { return k.expands })
	return append(ordered, slices.DeleteFunc(slices.Clone(list), func(k kept) bool { return !k.expands })...)
}

// take puts one variable of the registry over what is there.
func (v variables) take(k kept, known variables) {
	if k.expands {
		k.value = expanded(k.value, v, known)
	}
	key := strings.ToUpper(k.name)
	first, there := v[key]
	switch {
	case there && key == searchPath:
		v.put(k.name, strings.TrimSuffix(first.value, ";")+";"+k.value)
	case k.value == "":
		delete(v, key)
	default:
		v.put(k.name, k.value)
	}
}

// expanded is value with every %NAME% written out that one of the sets has, the
// first of them that does, and with any other left as it is written.
func expanded(value string, sets ...variables) string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(value, "%")
		out.WriteString(before)
		if !found {
			return out.String()
		}
		name, after, closed := strings.Cut(rest, "%")
		value = rest
		written := "%"
		for _, set := range sets {
			if v, there := set[strings.ToUpper(name)]; closed && there {
				written, value = v.value, after
				break
			}
		}
		out.WriteString(written)
	}
}

// keptUnder is the variables under one key. A key that is not there holds none.
func keptUnder(root registry.Key, path string) ([]kept, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the variables under %s: %w", path, err)
	}
	defer func() { _ = key.Close() }()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil, fmt.Errorf("the names under %s: %w", path, err)
	}
	var found []kept
	for _, name := range names {
		value, kind, err := key.GetStringValue(name)
		switch {
		case errors.Is(err, registry.ErrNotExist), errors.Is(err, registry.ErrUnexpectedType), !nameable(name):
			// Deleted since the names were read, not text, or a name no program
			// can be given - none of them a variable of a new program.
			continue
		case err != nil:
			return nil, fmt.Errorf("the variable %s: %w", name, err)
		}
		found = append(found, kept{name, value, kind == registry.EXPAND_SZ})
	}
	return found, nil
}

// nameable is whether a registry value's name can be the name of a variable:
// the unnamed value of a key is none, and an equals sign ends a name.
func nameable(name string) bool { return name != "" && !strings.Contains(name, "=") }
