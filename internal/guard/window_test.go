package guard

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
)

// THE WINDOW READS THE SCHEMA THE COMMAND LINE WRITES (ADR121 point 1). The
// window refuses a document whose schema_version is not the one it reads, and
// it may not import the renderer that declares the version (ADR124) - so the
// two constants are compared here, read out of the source of both, the way
// this package reads everything: without importing either.
//
// Without this, a MINOR raised in the renderer would leave the window refusing
// every report of its own release with a sentence about another version, and
// the first to notice would be a person with the window open.

// schemaSides are the two declarations, as file and constant.
var schemaSides = [2]struct{ file, name string }{
	{"internal/adapter/render/json.go", "SchemaVersion"},
	{"internal/document/document.go", "SchemaVersion"},
}

// TestTheWindowReadsTheSchemaTheCommandLineWrites compares the two.
func TestTheWindowReadsTheSchemaTheCommandLineWrites(t *testing.T) {
	values := bothSides(t, schemaSides, "the schema the window reads")
	if values[0] != values[1] {
		t.Errorf("the command line writes schema %q (%s) and the window reads %q (%s) - the window would refuse every "+
			"report of its own release", values[0], schemaSides[0].file, values[1], schemaSides[1].file)
	}
}

// THE WINDOW LEADS TO THE REPOSITORY THE SBOM NAMES (ADR122). GitHub on the
// window's bar and the namespace of the software bill of materials both say
// where this project lives, and neither can import the other: the SBOM's is
// the constant of a command, and the window imports nothing of a command.
// So the two are read out of the source and compared, as the schema is - a
// project that moves would otherwise move in one of them.
var repositorySides = [2]struct{ file, name string }{
	{"cmd/sbom/spdx.go", "repository"},
	{"internal/gui/words/words.go", "RepositoryURL"},
}

// TestTheWindowLeadsToTheRepositoryTheSBOMNames compares the two.
func TestTheWindowLeadsToTheRepositoryTheSBOMNames(t *testing.T) {
	values := bothSides(t, repositorySides, "the repository GitHub leads to")
	if values[0] != values[1] {
		t.Errorf("the SBOM names the repository %q (%s) and the window's GitHub leads to %q (%s)",
			values[0], repositorySides[0].file, values[1], repositorySides[1].file)
	}
}

// THE WINDOW SETS APART THE VARIABLES NOBODY SET AS THE TERMINAL DOES (ADR137).
// It lists the findings of absent variables as one paragraph of names and may
// not import the report package that writes their sentence (ADR124), so it
// holds copies of the two marks the terminal goes by: the words after the name,
// and where the finding was known from. A sentence reworded in the report would
// otherwise leave the window with two dozen rows of it, and a renamed source
// would leave it setting nothing apart.
var notSetSides = [][2]struct{ file, name string }{
	{{"internal/core/report/notset.go", "notSetWords"}, {"internal/document/document.go", "notSetWords"}},
	{{"internal/core/report/finding.go", "SourceDefault"}, {"internal/document/document.go", "sourceDefault"}},
}

// THE WINDOW SORTS THE PROGRAMS BY THE REPORT'S OWN WORDS (ADR191). It tells a
// program that goes past a proxy from one that goes through it by the route and
// the place that decided, and holds copies of those tokens for the reason above.
// One renamed in the report would turn every program into "not established".
var programSides = [][2]struct{ file, name string }{
	{{programRoute, "RouteProxy"}, {windowPrograms, "routeProxy"}},
	{{programRoute, "RouteDirect"}, {windowPrograms, "routeDirect"}},
	{{programRoute, "DecidedByOwnSettings"}, {windowPrograms, "ByOwnSettings"}},
	{{programRoute, "DecidedByEnvironment"}, {windowPrograms, "ByEnvironment"}},
	{{programRoute, "DecidedBySystemSettings"}, {windowPrograms, "BySystemSettings"}},
	{{programRoute, "DecidedByScript"}, {windowPrograms, "ByScript"}},
	{{programRoute, "DecidedByNothing"}, {windowPrograms, "ByNothing"}},
}

const (
	programRoute   = "internal/core/report/program_route.go"
	windowPrograms = "internal/document/programs.go"
)

// TestTheWindowSortsTheProgramsByTheReportsWords compares each pair.
func TestTheWindowSortsTheProgramsByTheReportsWords(t *testing.T) {
	for _, sides := range programSides {
		if values := bothSides(t, sides, "which way a program goes"); values[0] != values[1] {
			t.Errorf("the report writes %q (%s) and the window looks for %q (%s)",
				values[0], sides[0].name, values[1], sides[1].name)
		}
	}
}

// TestTheWindowSetsApartTheVariablesTheReportSetsApart compares each pair.
func TestTheWindowSetsApartTheVariablesTheReportSetsApart(t *testing.T) {
	for _, sides := range notSetSides {
		values := bothSides(t, sides, "the variables nobody set")
		if values[0] != values[1] {
			t.Errorf("the report says %q (%s %s) and the window looks for %q (%s %s)",
				values[0], sides[0].file, sides[0].name, values[1], sides[1].file, sides[1].name)
		}
	}
}

// THE WINDOW OFFERS THE AUTHORITY'S CERTIFICATE BY THE REPORT'S OWN MARKS
// (ADR166 point 4), copied for the reason above: the stand-in a command
// carries for the certificate until a file is named, the words that open the
// trust layer's note when --save-ca wrote no file, and that layer's id. A
// stand-in renamed in the report would leave the button off every report that
// needs it, and a reworded note would leave a failed save said as saved.
var authoritySides = [][2]struct{ file, name string }{
	{{"internal/core/trust/machine.go", "certificatePlaceholder"}, {"internal/document/document.go", "certificatePlaceholder"}},
	{{"internal/core/trust/savedca.go", "UnsavedPrefix"}, {"internal/document/document.go", "unsavedPrefix"}},
	{{"internal/core/layer/layer.go", "TrustMatrix"}, {"internal/document/document.go", "trustLayer"}},
}

// TestTheWindowOffersTheCertificateByTheReportsMarks compares each pair.
func TestTheWindowOffersTheCertificateByTheReportsMarks(t *testing.T) {
	for _, sides := range authoritySides {
		values := bothSides(t, sides, "the authority's certificate")
		if values[0] != values[1] {
			t.Errorf("the report writes %q (%s %s) and the window looks for %q (%s %s)",
				values[0], sides[0].file, sides[0].name, values[1], sides[1].file, sides[1].name)
		}
	}
}

// THE WINDOW KNOWS A COMMAND THAT SETS A VARIABLE BY HOW IT OPENS. What an
// export command did it cannot see, and what a setx command did only when it
// could read the account's variables again, so it says under the verdict how to
// check one. A command that opened another way in the report would leave that
// sentence out, and "nothing changed" would read as "the command did not work".
var variableSides = [][2]struct{ file, name string }{
	{{"internal/core/report/remediation.go", "SetForAccount"}, {"internal/document/changes.go", "accountCommand"}},
	{{"internal/core/report/remediation.go", "SetForShell"}, {"internal/document/changes.go", "shellCommand"}},
}

// TestTheWindowKnowsTheCommandsThatSetAVariable compares each pair.
func TestTheWindowKnowsTheCommandsThatSetAVariable(t *testing.T) {
	for _, sides := range variableSides {
		values := bothSides(t, sides, "the commands that set a variable")
		if values[0] != values[1] {
			t.Errorf("the report opens the command with %q (%s %s) and the window looks for %q (%s %s)",
				values[0], sides[0].file, sides[0].name, values[1], sides[1].file, sides[1].name)
		}
	}
}

// bothSides reads the two string constants a guard compares, failing when a
// file or a constant is not there - a guard with nothing to read would be
// green about nothing. what names the guard in that failure.
func bothSides(t *testing.T, sides [2]struct{ file, name string }, what string) [2]string {
	t.Helper()
	tr := mustLoadModule(t)
	var values [2]string
	for i, side := range sides {
		sf, ok := fileOf(tr, side.file)
		if !ok {
			t.Fatalf("%s is not in the tree - the guard on %s has nothing to read", side.file, what)
		}
		value, found := stringConstant(sf.file, side.name)
		if !found {
			t.Fatalf("%s declares no string constant %s", side.file, side.name)
		}
		values[i] = value
	}
	return values
}

// TestTheSchemaConstantIsReadAndNothingElse is the canary of the reading
// above: the constant is found by its name, in a group or on its own, and a
// variable or a constant of another name is not it.
func TestTheSchemaConstantIsReadAndNothingElse(t *testing.T) {
	for _, c := range []struct {
		label, src, want string
		found            bool
	}{
		{"a constant on its own", "package p\n\nconst SchemaVersion = \"9.1\"\n", "9.1", true},
		{"a constant in a group", "package p\n\nconst (\n\tOther = \"x\"\n\tSchemaVersion = \"9.2\"\n)\n", "9.2", true},
		// The report's sources are constants of a type of their own.
		{"a constant of a named type", "package p\n\ntype S string\n\nconst SchemaVersion S = \"9.5\"\n", "9.5", true},
		{"a variable of the name", "package p\n\nvar SchemaVersion = \"9.3\"\n", "", false},
		{"a constant of another name", "package p\n\nconst Schema = \"9.4\"\n", "", false},
		{"a constant that is not a string", "package p\n\nconst SchemaVersion = 9\n", "", false},
		// A rune unquotes as well as a string does, so only the kind of the
		// literal tells it from the version.
		{"a rune constant", "package p\n\nconst SchemaVersion = 'x'\n", "", false},
	} {
		got, found := stringConstant(sourceFrom(t, "p/p.go", c.src).file, "SchemaVersion")
		if got != c.want || found != c.found {
			t.Errorf("%s: read %q (found %v), want %q (found %v)", c.label, got, found, c.want, c.found)
		}
	}
}

// fileOf is the file of the tree at rel.
func fileOf(tr tree, rel string) (sourceFile, bool) {
	for _, sf := range tr.files {
		if sf.rel == filepath.ToSlash(rel) {
			return sf, true
		}
	}
	return sourceFile{}, false
}

// stringConstant is the value of the string constant name declared at the top
// of f.
func stringConstant(f *ast.File, name string) (string, bool) {
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, id := range vs.Names {
				if id.Name != name || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return "", false
				}
				value, err := strconv.Unquote(lit.Value)
				return value, err == nil
			}
		}
	}
	return "", false
}
