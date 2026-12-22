package guard

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"strings"
	"testing"
)

// windowWordsDir is the package that holds every word the window writes.
const windowWordsDir = "internal/gui/words"

// TestEveryWordOfTheWindowIsShownSomewhere - a word no screen asks for is text
// somebody keeps correct for a window that never says it. Nothing else notices
// one: the compiler reports an unused import and never an unused constant, and
// the catalogue's own test reads the words from the map, so it finds this one
// there and passes.
func TestEveryWordOfTheWindowIsShownSomewhere(t *testing.T) {
	requireNoViolations(t, checkWindowWordsUsed(mustLoadModule(t)), "a word of the window no screen shows")
}

// TestTheUnusedWordGuardCanFail plants one word a screen shows, one the package
// itself hands out and one nobody asks for. Only the last is reported, and a
// test asking for it does not save it.
func TestTheUnusedWordGuardCanFail(t *testing.T) {
	catalogue := `package words

type Key string

const (
	Shown   Key = "a.shown"
	Handed  Key = "a.handed"
	Orphan  Key = "a.orphan"
	NotAKey     = "a.other"
)

var english = map[Key]string{Shown: "Shown", Handed: "Handed", Orphan: "Orphan"}

var kinds = map[string]Key{"handed": Handed}
`
	inTest := sourceFrom(t, "internal/gui/screens/start_test.go", "package screens\n\nvar _ = words.T(words.Orphan)\n")
	inTest.isTest = true
	planted := tree{files: []sourceFile{
		sourceFrom(t, windowWords, catalogue),
		sourceFrom(t, "internal/gui/screens/start.go", "package screens\n\nvar title = words.T(words.Shown)\n"),
		inTest,
	}}
	violations := checkWindowWordsUsed(planted)
	if len(violations) != 1 {
		t.Fatalf("%d violation(s), and exactly one word is asked for by nobody: %v", len(violations), violations)
	}
	requireViolation(t, violations, "Orphan is a word no screen asks for")

	// A package read as empty is one that moved, never one with nothing unused.
	requireViolation(t, checkWindowWordsUsed(tree{}), "no word of the window was found")
}

// checkWindowWordsUsed reports every constant of type Key in the words package
// that the shipped code never uses. A use is the name anywhere but in its own
// declaration or as the key of a map, which is where its text is written.
func checkWindowWordsUsed(tr tree) []Violation {
	type word struct {
		sf  sourceFile
		pos token.Pos
	}
	declared, used := map[string]word{}, map[string]bool{}
	for _, sf := range tr.files {
		if sf.isTest {
			continue
		}
		inWords := path.Dir(sf.rel) == windowWordsDir
		if inWords {
			for _, name := range keyConstants(sf) {
				declared[name.Name] = word{sf, name.Pos()}
			}
		}
		for _, name := range wordUses(sf, inWords) {
			used[name] = true
		}
	}
	if len(declared) == 0 {
		return []Violation{{windowWords, 1, "no word of the window was found - the package has moved, or Key is declared another way"}}
	}
	var violations []Violation
	for name, w := range declared {
		if !used[name] {
			violations = append(violations, Violation{w.sf.rel, w.sf.fset.Position(w.pos).Line, fmt.Sprintf(
				"%s is a word no screen asks for - delete it with its text, or show it", name)})
		}
	}
	return sortViolations(violations)
}

// keyConstants is the name of every constant a file declares with the type Key.
func keyConstants(sf sourceFile) []*ast.Ident {
	var names []*ast.Ident
	for _, decl := range sf.file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, isValue := spec.(*ast.ValueSpec)
			if !isValue {
				continue
			}
			if typed, isIdent := vs.Type.(*ast.Ident); isIdent && typed.Name == "Key" {
				names = append(names, vs.Names...)
			}
		}
	}
	return names
}

// wordUses is every name a file could be asking a word by: words.Name from
// outside, and the bare name inside the package.
func wordUses(sf sourceFile, inWords bool) []string {
	var names []string
	writes := map[*ast.Ident]bool{}
	if inWords {
		for _, name := range keyConstants(sf) {
			writes[name] = true
		}
	}
	ast.Inspect(sf.file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if from, ok := node.X.(*ast.Ident); ok && strings.EqualFold(from.Name, "words") {
				names = append(names, node.Sel.Name)
			}
		case *ast.KeyValueExpr:
			if key, ok := node.Key.(*ast.Ident); ok {
				writes[key] = true
			}
		case *ast.Ident:
			if inWords && !writes[node] {
				names = append(names, node.Name)
			}
		}
		return true
	})
	return names
}
