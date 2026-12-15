package dotnet

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// hostSpelling is the twin of the one in probe/binaries_test.go, where the
// comment explains why the probe test packages need it.
func hostSpelling(path string) string {
	return strings.ReplaceAll(path, `\`, string(filepath.Separator))
}

// The Windows tree these fixtures describe, spelled for the host.
var (
	dotnetDir      = hostSpelling(`C:\Program Files\dotnet`)
	dotnetExe      = hostSpelling(`C:\Program Files\dotnet\dotnet.exe`)
	pwshDir        = hostSpelling(`C:\Program Files\PowerShell\7`)
	pwshExe        = hostSpelling(`C:\Program Files\PowerShell\7\pwsh.exe`)
	appsDir        = hostSpelling(`C:\Users\jdoe\AppData\Local\Microsoft\WindowsApps`)
	appsPackageDir = hostSpelling(`C:\Users\jdoe\AppData\Local\Microsoft\WindowsApps\Microsoft.PowerShell_8wekyb3d8bbwe`)
	appsPwsh       = hostSpelling(`C:\Users\jdoe\AppData\Local\Microsoft\WindowsApps\pwsh.exe`)
	appsPackPwsh   = hostSpelling(`C:\Users\jdoe\AppData\Local\Microsoft\WindowsApps\Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe`)
	psDir          = hostSpelling(`C:\Windows\System32\WindowsPowerShell\v1.0`)
	psDirLoud      = hostSpelling(`C:\WINDOWS\System32\WindowsPowerShell\v1.0`)
	psExe          = hostSpelling(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`)
)

const storePackage = "Microsoft.PowerShell_8wekyb3d8bbwe"

// sourceOf opens exactly these files, whatever the case of the path asked.
func sourceOf(paths ...string) func(string) (io.ReadCloser, error) {
	key := func(path string) string { return strings.ToLower(filepath.Clean(path)) }
	present := map[string]bool{}
	for _, path := range paths {
		present[key(path)] = true
	}
	return func(path string) (io.ReadCloser, error) {
		if !present[key(path)] {
			return nil, errors.New("no such file")
		}
		return io.NopCloser(strings.NewReader("MZ")), nil
	}
}

// aliasesOf names the package behind each alias, and refuses every other path.
func aliasesOf(packages map[string]string) func(string) (string, error) {
	return func(path string) (string, error) {
		if pkg, ok := packages[filepath.Clean(path)]; ok {
			return pkg, nil
		}
		return "", errors.New("not an alias")
	}
}

func noLinks(path string) (string, error) { return path, nil }

func noAliases(string) (string, error) { return "", errors.New("not an alias") }

func ask(t *testing.T, ask func(context.Context, [][]byte) ([]report.TrustStore, error)) []report.TrustStore {
	t.Helper()
	if ask == nil {
		t.Fatal("no probe on Windows")
	}
	stores, err := ask(t.Context(), [][]byte{[]byte("leaf")})
	if err != nil {
		t.Fatalf("the probe returned an error, and it has nothing to fail at: %v", err)
	}
	return stores
}

// EVERY ROW TAKES THE ANSWER OF THIS ACCOUNT'S STORE AND CLAIMS NONE OF ITS OWN -
// ADR170. The three programs judge with the user chain engine (dotnet/runtime
// and referencesource, measured with probe S41), so each row names the
// system-store row for CurrentUser and waits for the trust layer to hand it
// that row's answer.
func TestEachProgramIsARowJudgedByThisAccountsStore(t *testing.T) {
	stores := ask(t, Probe(sourceOf(dotnetExe, pwshExe, psExe), noLinks, noAliases,
		[]string{dotnetDir, pwshDir, psDir}, "windows"))

	want := []struct{ runtime, instance string }{{"dotnet", dotnetExe}, {"pwsh", pwshExe}, {"powershell", psExe}}
	if len(stores) != len(want) {
		t.Fatalf("got %d rows, want %d: %+v", len(stores), len(want), stores)
	}
	for i, w := range want {
		s := stores[i]
		if s.Runtime != w.runtime || s.Instance != w.instance {
			t.Errorf("row %d is %s %s, want %s %s", i, s.Runtime, s.Instance, w.runtime, w.instance)
		}
		if s.DefersTo == nil || *s.DefersTo != (report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: report.InstanceCurrentUser}) {
			t.Errorf("%s does not name this account's store as its answer: %+v", s.Runtime, s.DefersTo)
		}
		if s.TrustsPresentedChain != nil || s.Fix != nil || s.Backend != "" {
			t.Errorf("%s claims something of its own: %+v", s.Runtime, s)
		}
		if s.StoreForm != report.StoreSystem || len(s.SelectedBy) != 1 || s.SelectedBy[0] != "PATH" {
			t.Errorf("%s does not say it is the platform's store reached through PATH: %+v", s.Runtime, s)
		}
	}
}

// WINDOWS ONLY - ADR170, decided by the owner. Elsewhere there is no probe at
// all, so the coverage note does not name runtimes nobody asked.
func TestThereIsNoProbeOffWindows(t *testing.T) {
	for _, platform := range []string{"linux", "darwin", ""} {
		if Probe(sourceOf(dotnetExe), noLinks, noAliases, []string{dotnetDir}, platform) != nil {
			t.Errorf("a probe was made for %q", platform)
		}
	}
}

// A MACHINE WITHOUT ANY OF THEM HAS NO ROWS, and that is not an error.
func TestNoProgramIsNoRow(t *testing.T) {
	if stores := ask(t, Probe(sourceOf(), noLinks, noAliases, []string{dotnetDir, psDir}, "windows")); len(stores) != 0 {
		t.Errorf("rows for programs that are not here: %+v", stores)
	}
}

// ONE STORE PACKAGE IS ONE pwsh, however many aliases PATH reaches it through -
// measured on the owner's machine: a run typed in Store PowerShell reaches
// pwsh.exe in the package's alias directory and in WindowsApps itself. The row
// keeps the spelling PATH reached first. A pwsh installed as a file is another
// program and keeps its own row.
func TestAliasesOfOnePackageAreOnePwsh(t *testing.T) {
	aliases := aliasesOf(map[string]string{appsPwsh: storePackage, appsPackPwsh: strings.ToLower(storePackage)})
	stores := ask(t, Probe(sourceOf(pwshExe), noLinks, aliases, []string{appsPackageDir, appsDir, pwshDir}, "windows"))

	if len(stores) != 2 {
		t.Fatalf("got %d rows, want the alias and the installed file: %+v", len(stores), stores)
	}
	if stores[0].Runtime != "pwsh" || stores[0].Instance != appsPackPwsh {
		t.Errorf("the first row is %s %s, want the alias PATH reaches first", stores[0].Runtime, stores[0].Instance)
	}
	if stores[1].Instance != pwshExe {
		t.Errorf("the second row is %s, want the installed pwsh", stores[1].Instance)
	}
}

// TestTheCanaryTwoPackagesAreTwoRows is the other side of the rule above: were
// aliases folded by name rather than by package, two programs would be one row.
func TestTheCanaryTwoPackagesAreTwoRows(t *testing.T) {
	aliases := aliasesOf(map[string]string{appsPwsh: storePackage, appsPackPwsh: "Microsoft.PowerShellPreview_8wekyb3d8bbwe"})
	if stores := ask(t, Probe(sourceOf(), noLinks, aliases, []string{appsPackageDir, appsDir}, "windows")); len(stores) != 2 {
		t.Errorf("two packages gave %d rows, want 2: %+v", len(stores), stores)
	}
}

// ONE FILE REACHED THROUGH TWO SPELLINGS OF A DIRECTORY IS ONE ROW where case
// folds - PATH on the owner's machine carries System32 as Windows and WINDOWS.
// Where the filesystem tells case apart they are two files, and two rows.
func TestOnePowerShellReachedByTwoSpellingsIsOneRowWhereCaseFolds(t *testing.T) {
	stores := ask(t, Probe(sourceOf(psExe), noLinks, noAliases, []string{psDir, psDirLoud}, "windows"))
	want := 2
	if probe.PathKey(psDir) == probe.PathKey(psDirLoud) {
		want = 1
	}
	if len(stores) != want {
		t.Errorf("got %d rows for one powershell.exe, want %d: %+v", len(stores), want, stores)
	}
}
