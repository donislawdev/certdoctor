package guard

import (
	"crypto/tls"
	"fmt"
	"go/ast"
	"testing"
)

// olderOfferAllowlist names the files allowed to name a TLS version below 1.2
// or a cipher suite crypto/tls calls insecure - ADR159.
//
// WHY THIS LIST EXISTS. The older offer reaches a server that speaks only TLS
// 1.0 or only RC4, so that L4 can say which, and it is one connection made only
// after the first offer was refused. The same lines anywhere else would be a
// client of this program offering what the RFCs forbid by default, and nothing
// else in the tree would notice.
//
// IT COVERS TEST FILES TOO, for the reason the verification guard gives: a test
// wanting these names arrives as a decision on this list.
var olderOfferAllowlist = map[string]bool{
	// The older offer itself, added 2026-12-01 with the code it covers - in the
	// file already allowed to dial and to skip verification, because the older
	// offer is one more handshake made there.
	"internal/adapter/handshake/handshake.go": true,
	// Servers that speak only TLS 1.0, 1.1 or RC4 - the state the older offer
	// exists to diagnose, stood up on loopback.
	"internal/adapter/handshake/older_test.go": true,
	// This guard, which asks the library for its insecure suites so that it
	// knows their names without a copy of them.
	"internal/guard/older_test.go": true,
}

// TestNothingOutsideTheAllowlistMakesTheOlderOffer is ADR159 turned into
// something a machine can check.
func TestNothingOutsideTheAllowlistMakesTheOlderOffer(t *testing.T) {
	tr := mustLoadModule(t)
	requireNoViolations(t, checkOlderOffer(tr), "the older TLS offer named outside the allowlist")
}

// TestTheOlderOfferGuardCanFail is the canary, and it names every shape the
// fixture plants: a version constant, a suite constant, and the library's list.
func TestTheOlderOfferGuardCanFail(t *testing.T) {
	tr := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "older_offer.go", "internal/adapter/probe/planted.go")},
	}
	violations := checkOlderOffer(tr)
	requireViolation(t, violations, "may not make the older TLS offer")
	if len(violations) != 3 {
		t.Errorf("reported %d violations and the fixture plants three - a version, a suite and the list: %v",
			len(violations), violations)
	}
}

// TestTheOlderOfferAllowlistNamesFilesThatExist - OBS63, as for the other lists.
func TestTheOlderOfferAllowlistNamesFilesThatExist(t *testing.T) {
	tr := mustLoadModule(t)
	present := map[string]bool{}
	for _, sf := range tr.files {
		present[sf.rel] = true
	}
	for named := range olderOfferAllowlist {
		if !present[named] {
			t.Errorf("the older offer allowlist names %q, and no such file is in this module - "+
				"an exemption for a file that does not exist excuses whatever takes that name next", named)
		}
	}
}

// olderNames is every identifier that makes the older offer: the versions
// below TLS 1.2, the library's list of insecure suites, and each suite on it.
//
// THE SUITES COME FROM THE LIBRARY, NOT FROM A COPY HERE, so a suite a later Go
// moves onto that list is guarded the day the toolchain changes.
func olderNames() map[string]bool {
	names := map[string]bool{"VersionSSL30": true, "VersionTLS10": true, "VersionTLS11": true, "InsecureCipherSuites": true}
	for _, suite := range tls.InsecureCipherSuites() {
		names[suite.Name] = true
	}
	return names
}

// checkOlderOffer reports every file outside the allowlist that names one of
// olderNames.
//
// IT READS THE IDENTIFIER, LIKE THE VERIFICATION GUARD, and has the same blind
// spot said out loud: a number written where a constant belongs, 0x0301 as a
// floor, passes. This guard defends one decision, ADR159, against spreading by
// the ordinary route.
func checkOlderOffer(tr tree) []Violation {
	names := olderNames()
	var violations []Violation
	for _, sf := range tr.files {
		if olderOfferAllowlist[sf.rel] {
			continue
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			ident, ok := n.(*ast.Ident)
			if !ok || !names[ident.Name] {
				return true
			}
			violations = append(violations, Violation{sf.rel, sf.fset.Position(ident.Pos()).Line, fmt.Sprintf(
				"%s may not make the older TLS offer (%s) - ADR159 puts TLS 1.0, 1.1 and the suites crypto/tls "+
					"calls insecure in one file, used only after a server refused the first offer", sf.rel, ident.Name)})
			return true
		})
	}
	return sortViolations(violations)
}
