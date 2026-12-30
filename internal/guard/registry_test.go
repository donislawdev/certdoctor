package guard

import (
	"go/ast"
	"strings"
	"testing"
)

// THE ACCOUNT'S VARIABLES ARE READ THROUGH A PACKAGE THAT ALSO WRITES THE REGISTRY,
// and that opens the registry of another computer in one call (ADR188). This
// program changes nothing on the machine it diagnoses and connects nowhere it
// was not pointed at, so what may be named from the package is a closed list:
// the calls that read, of this computer.

// registryLibrary is the package, and registryNames what may be named from it.
const registryLibrary = "golang.org/x/sys/windows/registry"

var registryNames = map[string]bool{
	"OpenKey": true, "Key": true, "LOCAL_MACHINE": true, "CURRENT_USER": true, "QUERY_VALUE": true,
	"EXPAND_SZ": true, "ErrNotExist": true, "ErrUnexpectedType": true,
}

// registryWrites are the methods of a key that change the registry (value.go of
// golang.org/x/sys v0.51.0, read 2026-12-24). A method is called on a variable, so
// it is known by its name alone, in a file that imports the package.
var registryWrites = map[string]bool{
	"SetStringValue": true, "SetExpandStringValue": true, "SetStringsValue": true, "SetBinaryValue": true,
	"SetDWordValue": true, "SetQWordValue": true, "DeleteValue": true,
}

// TestTheRegistryIsOnlyRead is the guard on the tree, and one that found no file
// to read would be green about nothing.
func TestTheRegistryIsOnlyRead(t *testing.T) {
	const reader = "internal/adapter/account/account_windows.go"
	tr := mustLoadModule(t)
	if sf, ok := fileOf(tr, reader); !ok || !importsPackage(sf, registryLibrary) {
		t.Fatalf("%s does not read the registry through %s any more, so this guard has nothing to hold", reader, registryLibrary)
	}
	requireNoViolations(t, checkRegistry(tr.files), "the registry written, or another computer's opened")
}

// TestTheRegistryGuardCanFail plants each way out, and the way in that is ours.
func TestTheRegistryGuardCanFail(t *testing.T) {
	const imported = "package p\n\nimport \"" + registryLibrary + "\"\n\n"
	for name, c := range map[string]struct{ src, want string }{
		"another computer's registry":             {imported + "var k, _ = registry.OpenRemoteKey(\"\", registry.LOCAL_MACHINE)\n", "OpenRemoteKey"},
		"a key made":                              {imported + "var k, _, _ = registry.CreateKey(registry.CURRENT_USER, \"E\", registry.QUERY_VALUE)\n", "CreateKey"},
		"a key opened to write":                   {imported + "var k, _ = registry.OpenKey(registry.CURRENT_USER, \"E\", registry.SET_VALUE)\n", "SET_VALUE"},
		"a value written on a root":               {imported + "var err = registry.CURRENT_USER.SetStringValue(\"A\", \"b\")\n", "SetStringValue"},
		"a value deleted":                         {imported + "func f(k registry.Key) error { return k.DeleteValue(\"A\") }\n", "DeleteValue"},
		"the same under another name":             {"package p\n\nimport r \"" + registryLibrary + "\"\n\nvar err = r.DeleteKey(r.CURRENT_USER, \"E\")\n", "DeleteKey"},
		"a key opened to read":                    {imported + "var k, _ = registry.OpenKey(registry.CURRENT_USER, \"E\", registry.QUERY_VALUE)\n", ""},
		"a method of that name on something else": {"package p\n\nfunc f(list interface{ DeleteValue(string) }) { list.DeleteValue(\"A\") }\n", ""},
	} {
		got := checkRegistry([]sourceFile{sourceFrom(t, "cmd/certdoctor-gui/planted_windows.go", c.src)})
		if c.want == "" {
			requireNoViolations(t, got, name)
			continue
		}
		requireViolation(t, got, c.want)
	}
}

// checkRegistry reports what a file takes from the package beyond registryNames,
// and the writing methods of a key in a file that imports it. Tests are read as
// well: one that wrote the registry would write it on the machine it runs on.
func checkRegistry(files []sourceFile) []Violation {
	var violations []Violation
	for _, sf := range files {
		if !importsPackage(sf, registryLibrary) {
			continue
		}
		paths, _ := importPaths(sf.file)
		ast.Inspect(sf.file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name, of := strings.CutPrefix(spelled(sel, paths), registryLibrary+".")
			if of && !registryNames[name] || registryWrites[sel.Sel.Name] {
				violations = append(violations, violationAt(sf, sel, "%s uses %s of the registry package, and this program only "+
					"reads the registry, and only this computer's", sf.rel, sel.Sel.Name))
			}
			return true
		})
	}
	return violations
}
