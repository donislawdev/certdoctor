//go:build windows

package systemstore

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// THE wsl.exe OF THIS WINDOWS IS STARTED BY ITS FULL PATH. A bare name would be
// looked for in PATH, and the first wsl.exe there may be anybody's.
func TestWSLIsStartedByItsFullPath(t *testing.T) {
	var started []string
	run := startWSL(func(_ context.Context, name string, args ...string) (probe.Output, error) {
		started = append([]string{name}, args...)
		return probe.Output{}, nil
	})
	if _, err := run(t.Context(), "--list"); err != nil {
		t.Fatal(err)
	}
	if len(started) != 2 || !filepath.IsAbs(started[0]) || started[1] != "--list" ||
		!strings.HasSuffix(strings.ToLower(started[0]), `\system32\wsl.exe`) {
		t.Errorf("started %q, want System32\\wsl.exe by its full path and the argument as given", started)
	}
}

// ONLY WHAT WSL WROTE DOWN AS INSTALLED IS A DISTRIBUTION. The registry of the
// machine this runs on is read and never written: a key that is not there, one
// whose subkeys are something else, and a path no key can have.
func TestTheRegistryNamesOnlyDistributions(t *testing.T) {
	for under, fails := range map[string]bool{
		`Software\certdoctor has no such key`: false,
		`Control Panel`:                       false,
		"a path with a NUL \x00 in it":        true,
	} {
		if names, err := registeredDistributions(under); len(names) != 0 || (err != nil) != fails {
			t.Errorf("%q: got %q and %v, want no name, and an error only where the path is none", under, names, err)
		}
	}
	if _, err := installedDistribution(0, "no key is open here"); err == nil {
		t.Error("a subkey that cannot be opened was read as one that describes no distribution")
	}
}

// THE PROBE THE PROGRAM BUILDS, on whatever distributions this machine has. None
// is started: the runner here answers that none is running.
func TestTheProbeAsksWithoutStartingADistribution(t *testing.T) {
	var withheld []string
	var asked [][]string
	build := WSL(func(names ...string) probe.Runner {
		withheld = names
		return func(_ context.Context, _ string, args ...string) (probe.Output, error) {
			asked = append(asked, args)
			return probe.Output{}, nil
		}
	}, time.Now)
	stores, err := build(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(withheld, []string{"WSLENV", "WSL_UTF8"}) {
		t.Errorf("wsl.exe is started without %q", withheld)
	}
	if len(asked) > 1 || len(asked) == 0 && len(stores) != 0 {
		t.Errorf("asked %q for %d rows, want one question about what is running", asked, len(stores))
	}
	for _, store := range stores {
		if store.Runtime != report.RuntimeWSL || store.Instance == "" || store.NotAssessed != wslStopped {
			t.Errorf("got %+v, want a row that says the distribution is not running", store)
		}
	}
}
