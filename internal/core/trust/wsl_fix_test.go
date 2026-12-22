package trust

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// aDistribution is the row the wsl probe writes for a running distribution whose
// bundle holds no signer - ADR179.
func aDistribution(name string) report.TrustStore {
	s := aRefusedStore(report.RuntimeWSL, name, "/etc/ssl/certs/ca-certificates.crt")
	s.SourceFolder = "/usr/local/share/ca-certificates"
	return s
}

// THE COMMAND IS THE ONE THAT WAS MEASURED - probe S46, 2026-12-22 - with the
// certificate named or left to fill in. It is spelled out whole, because a person
// pastes it whole.
func TestTheCommandForADistributionAppendsAndLeavesACopy(t *testing.T) {
	saved := Machine{OS: "windows", Certificate: `C:\Users\jdoe\my ca.pem`,
		Authority: &report.Anchor{CommonName: "Corp Root", FingerprintSHA256: "1a2b3c4d5e6f"}}
	cases := map[string]struct {
		machine      Machine
		command      string
		placeholders []string
	}{
		"nothing saved": {aMachine(), `type "<certificate.pem>" | wsl.exe -d Ubuntu-26.04 -u root --exec sh -c ` +
			`"sed 's/^.*-----BEGIN/-----BEGIN/' | tee -a '/etc/ssl/certs/ca-certificates.crt' > ` +
			`'/usr/local/share/ca-certificates/<alias>.crt'"`, []string{aliasPlaceholder, certificatePlaceholder}},
		"saved": {saved, `type "C:\Users\jdoe\my ca.pem" | wsl.exe -d Ubuntu-26.04 -u root --exec sh -c ` +
			`"sed 's/^.*-----BEGIN/-----BEGIN/' | tee -a '/etc/ssl/certs/ca-certificates.crt' > ` +
			`'/usr/local/share/ca-certificates/corp-root-1a2b3c4d.crt'"`, []string{}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fix, withheld := fixFor(aDistribution("Ubuntu-26.04"), true, false, c.machine)
			if fix == nil {
				t.Fatalf("no command: %q", withheld)
			}
			if fix.Command != c.command {
				t.Errorf("the command is\n%s\nwant\n%s", fix.Command, c.command)
			}
			if !slices.Equal(fix.Placeholders, c.placeholders) {
				t.Errorf("left to fill in: %q, want %q", fix.Placeholders, c.placeholders)
			}
			if fix.RequiresElevation {
				t.Error("it asks for a Windows administrator, and root inside a distribution is this account's own")
			}
		})
	}
}

// FEDORA AND RED HAT SAY WHICH PROGRAMS WAIT FOR A REBUILD, and no other
// distribution does.
func TestTheCaveatNamesTheRebuildWhereProgramsWaitForIt(t *testing.T) {
	fedora := aDistribution("FedoraLinux-44")
	fedora.StorePath, fedora.SourceFolder = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/pki/ca-trust/source/anchors"
	for name, c := range map[string]struct {
		store report.TrustStore
		says  bool
	}{"Fedora": {fedora, true}, "Ubuntu": {aDistribution("Ubuntu"), false}} {
		fix, withheld := fixFor(c.store, true, false, aMachine())
		if fix == nil {
			t.Fatalf("%s: no command: %q", name, withheld)
		}
		if got := strings.Contains(fix.Caveat, "only after update-ca-trust is run"); got != c.says {
			t.Errorf("%s: the caveat names update-ca-trust = %v, want %v: %s", name, got, c.says, fix.Caveat)
		}
	}
}

// A COMMAND THAT COULD DO SOMETHING ELSE IS NOT WRITTEN, and the row says why.
// The name comes from the registry, where anybody may have written anything.
func TestNoCommandIsWrittenForADistributionItCouldMiss(t *testing.T) {
	folderless := aDistribution("Ubuntu")
	folderless.SourceFolder = ""
	midLine := aDistribution("Ubuntu")
	midLine.FileEnd = report.FileEndMidLine
	unseen := aDistribution("Ubuntu")
	unseen.FileEnd = report.FileEndUnseen
	cases := map[string]struct {
		store   report.TrustStore
		machine Machine
		says    string
	}{
		"a name with a quote":     {aDistribution(`Ubuntu" & calc "`), aMachine(), unwritablePath},
		"a name that is a switch": {aDistribution("--shutdown"), aMachine(), unwritablePath},
		"no name":                 {aDistribution(""), aMachine(), unwritablePath},
		"a certificate path a shell would read": {aDistribution("Ubuntu"),
			Machine{OS: "windows", Certificate: `C:\%TEMP%\ca.pem`}, unwritablePath},
		"no folder to leave a copy in": {folderless, aMachine(), noSourceFolder},
		"a bundle ending mid-line":     {midLine, aMachine(), endsMidLine},
		"a bundle whose end is unseen": {unseen, aMachine(), endUnseen},
		"outside Windows":              {aDistribution("Ubuntu"), posix(), ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if fix, withheld := fixFor(c.store, true, false, c.machine); fix != nil || withheld != c.says {
				t.Errorf("command %v, reason %q, want no command and %q", fix, withheld, c.says)
			}
		})
	}
}

// TWO DISTRIBUTIONS ARE TWO STORES, although both name the same path inside, and
// neither is the store of a Linux program that happens to spell it.
func TestEachDistributionIsCountedOnItsOwn(t *testing.T) {
	rows := []report.TrustStore{aDistribution("Debian"), aDistribution("Ubuntu"), aBundleStore()}
	_, refusing := sides(rows)
	if want := []string{"wsl Debian", "wsl Ubuntu", "curl /usr/bin/curl"}; !slices.Equal(refusing, want) {
		t.Errorf("not held by %q, want %q", refusing, want)
	}
}
