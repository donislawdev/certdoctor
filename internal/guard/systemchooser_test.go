package guard

import (
	"go/ast"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// THE SYSTEM'S FOLDER WINDOW BRINGS THREE THINGS NO OTHER FILE HAS (ADR178, the
// owner's decisions of 2026-12-22), and this file keeps each of them where it
// was put:
//
//   - C, on macOS, because AppKit offers its panel in Objective-C alone. The
//     toolkit's C and the OpenGL binding's are somebody else's. Our own is the
//     place a memory error can come from that no other guard here sees.
//   - a function called by its address, on Windows, because COM hands out a
//     table of them. A call by address says nothing about which function it
//     reaches, so none of the guards that read names can see through one.
//   - the session bus, on Linux. Its library can also start a bus, and can dial
//     whatever address the environment names, another computer's included.

// writesC are the files allowed to hold C, each with why.
var writesC = map[string]string{
	"internal/gui/chooser/panel_darwin.go": "the open panel of macOS is offered in Objective-C alone",
}

// nativeSources are the endings of the files cgo compiles beside a Go file that
// imports C, from its documentation (https://pkg.go.dev/cmd/cgo, read
// 2026-12-22). Go's own assembly (.s) and the icons of the programs (.syso) are
// not C.
var nativeSources = map[string]bool{
	".c": true, ".h": true, ".m": true, ".mm": true, ".cc": true, ".cpp": true, ".cxx": true,
	".hh": true, ".hpp": true, ".hxx": true, ".S": true, ".sx": true,
}

// byAddress are the ways to call a function by its address, and callsByAddress
// how many times each file may, with the reason beside the number.
var byAddress = map[string]bool{
	"syscall.SyscallN": true, "syscall.Syscall9": true, "syscall.Syscall12": true,
	"syscall.Syscall15": true, "syscall.Syscall18": true,
}

var callsByAddress = map[string]int{
	// The one method that calls a place of a COM object's table. Every place
	// it is given is a constant beside it, and a test reads a real dialog back.
	"internal/gui/chooser/dialog_windows.go": 1,
}

// busLibrary is the library the session bus is reached through, and busNames
// what may be named from it. A closed list, because what it is there to refuse
// has no common shape: SessionBus starts dbus-launch when it finds no bus, and
// SessionBus, ConnectSessionBus and Connect dial the address of the environment
// past the cut to sockets of this computer.
const busLibrary = "github.com/godbus/dbus/v5"

var busNames = map[string]bool{
	"Dial": true, "WithContext": true, "WithSignalHandler": true, "WithMatchInterface": true, "WithMatchMember": true,
	"Conn": true, "Signal": true, "Variant": true, "MakeVariant": true, "EscapeBusAddressValue": true,
}

// TestTheSystemsFolderWindowStaysInItsFiles is the guard on the tree, in both
// directions: nothing of the three anywhere else, and no entry of the lists
// left behind by code that is gone.
func TestTheSystemsFolderWindowStaysInItsFiles(t *testing.T) {
	tr := mustLoadModule(t)
	sources, err := nativeFiles(tr.root)
	if err != nil {
		t.Fatal(err)
	}
	requireNoViolations(t, checkFolderWindow(tr.files, sources), "C, a call by address or the session bus out of its place")
	for rel := range writesC {
		if sf, ok := fileOf(tr, rel); !ok || !importsPackage(sf, "C") {
			t.Errorf("%s is listed as holding C and holds none - delete the line, or the next C put there arrives allowed", rel)
		}
	}
	for rel, times := range callsByAddress {
		if sf, ok := fileOf(tr, rel); !ok || len(namedFrom(sf, byAddress)) != times {
			t.Errorf("%s is listed as calling by address %d time(s), and it does not - the number is what it does, never more", rel, times)
		}
	}
}

// TestTheFolderWindowGuardCanFail plants each of the three where it does not
// belong, and each of the shapes this tree uses where it does.
func TestTheFolderWindowGuardCanFail(t *testing.T) {
	const dialog, elsewhere = "internal/gui/chooser/dialog_windows.go", "internal/gui/parts/planted.go"
	const one = "func call(at uintptr) { _, _, _ = syscall.SyscallN(at) }\n"
	for name, c := range map[string]struct{ rel, src, want string }{
		"C in another file":                  {elsewhere, "package p\n\nimport \"C\"\n", "holds C"},
		"C in a test":                        {"internal/gui/chooser/planted_test.go", "package p\n\nimport \"C\"\n", "holds C"},
		"a call by address in another file":  {elsewhere, importsSyscall + one, "by its address"},
		"a second call in the file with one": {dialog, importsSyscall + one + "var again = syscall.SyscallN\n", "by its address"},
		"a bus that may be started":          {elsewhere, "package p\n\nimport \"" + busLibrary + "\"\n\nvar bus, _ = dbus.SessionBus()\n", "SessionBus"},
		"the same under another name":        {elsewhere, "package p\n\nimport b \"" + busLibrary + "\"\n\nvar bus, _ = b.ConnectSessionBus()\n", "ConnectSessionBus"},
		"the panel of macOS":                 {"internal/gui/chooser/panel_darwin.go", "package p\n\nimport \"C\"\n", ""},
		"the one call the dialog makes":      {dialog, importsSyscall + one, ""},
		"a bus that is dialled":              {elsewhere, "package p\n\nimport \"" + busLibrary + "\"\n\nvar bus, _ = dbus.Dial(\"unix:path=/run/bus\")\n", ""},
	} {
		got := checkFolderWindow([]sourceFile{asItsName(sourceFrom(t, c.rel, c.src))}, nil)
		if c.want == "" {
			requireNoViolations(t, got, name)
			continue
		}
		requireViolation(t, got, c.want)
	}

	planted := t.TempDir()
	for _, rel := range []string{"a/panel.m", "a/panel.go", "a/fast_amd64.s", "a/icon.syso", "testdata/planted.c", "another/go.mod", "another/planted.c"} {
		at := filepath.Join(planted, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sources, err := nativeFiles(planted)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sources, ","); got != "a/panel.m" {
		t.Errorf("the C found in a planted tree is %q, want a/panel.m alone", got)
	}
	requireViolation(t, checkFolderWindow(nil, sources), "holds C")
}

// checkFolderWindow reports C, calls by address and names of the bus library
// that no list above lets through. sources are the files of C itself, for
// which there is no list: ours is written in the Go file that calls it.
func checkFolderWindow(files []sourceFile, sources []string) []Violation {
	var violations []Violation
	for _, rel := range sources {
		violations = append(violations, Violation{File: rel, Detail: rel + " holds C, and no file of C is ours to have - " +
			"what is needed goes into a Go file named in writesC (ADR178)"})
	}
	for _, sf := range files {
		if importsPackage(sf, "C") && writesC[sf.rel] == "" {
			violations = append(violations, violationAt(sf, sf.file.Name, "%s holds C, and only the files of writesC may", sf.rel))
		}
		if sf.isTest {
			continue
		}
		if calls := namedFrom(sf, byAddress); len(calls) > callsByAddress[sf.rel] {
			violations = append(violations, violationAt(sf, calls[len(calls)-1], "%s calls a function by its address, where "+
				"nothing says which one it reaches", sf.rel))
		}
		violations = append(violations, busViolations(sf)...)
	}
	return violations
}

// busViolations are the names a file takes from the bus library that busNames
// does not hold.
func busViolations(sf sourceFile) []Violation {
	var violations []Violation
	paths, _ := importPaths(sf.file)
	ast.Inspect(sf.file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if name, of := strings.CutPrefix(spelled(sel, paths), busLibrary+"."); of && !busNames[name] {
			violations = append(violations, violationAt(sf, sel, "%s takes %s from the bus library, which can start a "+
				"program or dial an address nobody cut to this computer", sf.rel, name))
		}
		return true
	})
	return violations
}

// importsPackage says whether a file imports p, "C" included.
func importsPackage(sf sourceFile, p string) bool {
	for _, spec := range sf.file.Imports {
		if got, err := strconv.Unquote(spec.Path.Value); err == nil && got == p {
			return true
		}
	}
	return false
}

// namedFrom is every place a file names one of names, called or taken as a
// value.
func namedFrom(sf sourceFile, names map[string]bool) []ast.Node {
	var found []ast.Node
	paths, _ := importPaths(sf.file)
	ast.Inspect(sf.file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && names[spelled(sel, paths)] {
			found = append(found, sel)
		}
		return true
	})
	return found
}

// nativeFiles is every file of C under root that belongs to this module, by the
// same rule as its Go files.
func nativeFiles(root string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(root, func(at string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return descendOrSkip(root, at, entry)
		}
		if nativeSources[filepath.Ext(at)] {
			rel, err := filepath.Rel(root, at)
			if err != nil {
				return err
			}
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	return found, err
}

// asItsName marks a planted file as a test when its name says it is one.
func asItsName(sf sourceFile) sourceFile {
	sf.isTest = strings.HasSuffix(sf.rel, "_test.go")
	return sf
}
