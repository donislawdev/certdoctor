package guard

import (
	"go/ast"
	"testing"
)

// pemDecodeAllowlist names the files that may call pem.Decode, each for one
// block it has already cut out itself. Everything that walks a bundle asks
// certfacts.NextPEM, because pem.Decode answers that no block is left at the
// first entry it loses its place in - and a trust store read that way holds
// none of the authorities below a damaged entry.
var pemDecodeAllowlist = map[string]bool{
	// The reader itself, which hands it one entry at a time.
	"internal/tool/certfacts/pem.go": true,
	// A file that is one certificate and nothing else, which is counted first.
	"internal/adapter/output/atomic.go": true,
	// One block at a time, found the way curl on Schannel finds it.
	"internal/adapter/probe/git/schannel.go": true,
}

func TestABundleIsReadPastADamagedEntry(t *testing.T) {
	tr := mustLoadModule(t)
	requireNoViolations(t, checkPEMReaders(tr), "a bundle read with pem.Decode")
	calls := map[string]bool{}
	for _, sf := range tr.files {
		if len(pemDecodeCalls(sf)) > 0 {
			calls[sf.rel] = true
		}
	}
	for rel := range pemDecodeAllowlist {
		if !calls[rel] {
			t.Errorf("%s may call pem.Decode and does not, so its line here allows nothing - take it out", rel)
		}
	}
}

func TestThePEMReaderGuardCanFail(t *testing.T) {
	walks := "package git\n\nimport \"encoding/pem\"\n\nvar block, rest = pem.Decode(bundle)\n"
	planted := tree{files: []sourceFile{
		sourceFrom(t, "internal/adapter/probe/git/bundle.go", walks),
		sourceFrom(t, "internal/adapter/probe/git/schannel.go", walks),
	}}
	violations := checkPEMReaders(planted)
	requireViolation(t, violations, "certfacts.NextPEM")
	if len(violations) != 1 || violations[0].File != "internal/adapter/probe/git/bundle.go" {
		t.Errorf("one file reads a bundle with pem.Decode and the guard says %v", violations)
	}
}

// checkPEMReaders reports every call of pem.Decode in the shipped code outside
// the list.
func checkPEMReaders(tr tree) []Violation {
	var violations []Violation
	for _, sf := range tr.files {
		if sf.isTest || pemDecodeAllowlist[sf.rel] {
			continue
		}
		for _, line := range pemDecodeCalls(sf) {
			violations = append(violations, Violation{sf.rel, line,
				"pem.Decode gives up on the rest of a file at one damaged entry - walk it with certfacts.NextPEM"})
		}
	}
	return violations
}

// pemDecodeCalls is the line of every pem.Decode in sf.
func pemDecodeCalls(sf sourceFile) []int {
	var lines []int
	ast.Inspect(sf.file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Decode" {
			if from, ok := sel.X.(*ast.Ident); ok && from.Name == "pem" {
				lines = append(lines, sf.fset.Position(sel.Pos()).Line)
			}
		}
		return true
	})
	return lines
}
