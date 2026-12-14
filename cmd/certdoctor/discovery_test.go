package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/proxyconf"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// discoveryVariable tells the test binary, started as the discovery process,
// how to behave - so these tests run the real process on every platform
// without it asking anybody's DHCP or DNS.
const discoveryVariable = "CERTDOCTOR_TEST_DISCOVERY"

// serveTestDiscovery is the discovery process under go test.
func serveTestDiscovery() int {
	switch os.Getenv(discoveryVariable) {
	case "die":
		fmt.Fprintln(os.Stderr, "fatal error: planted by the test")
		return 2
	case "hang":
		// A native call nothing can stop, as WinHttpDetectAutoProxyConfigUrl is
		// with a silent DNS server.
		time.Sleep(time.Minute)
		return 0
	case "found":
		return serveDiscovery(func() proxy.Discovery {
			return proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: "http://wpad.test/wpad.dat",
				Source: proxy.NamedByDHCP, DisableWpad: proxy.On}
		})
	default:
		return serveDiscovery(func() proxy.Discovery {
			return proxy.Discovery{Outcome: proxy.DiscoveryNone, DisableWpad: proxy.Off}
		})
	}
}

// discoverer is the parent the program wires, built on every platform.
func discoverer(program string) proxyconf.Discoverer {
	return proxyconf.Discoverer{Start: startDiscovery, Program: program}
}

// TestDiscoveryAnswersThroughItsOwnProcess: what the process says arrives whole,
// through the real start and the real pipe.
//
// THE CANARY IS THE SAME PROCESS READ BY A PARENT OF ANOTHER VERSION: it has to
// be refused, or the first two checks would pass for a parent that believes any
// line - a file replaced while a run was going.
func TestDiscoveryAnswersThroughItsOwnProcess(t *testing.T) {
	t.Setenv(discoveryVariable, "found")
	got := discoverer(toolVersion).Discover(context.Background())
	want := proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: "http://wpad.test/wpad.dat",
		Source: proxy.NamedByDHCP, DisableWpad: proxy.On}
	if got != want {
		t.Errorf("found came back %+v, want %+v", got, want)
	}

	t.Setenv(discoveryVariable, "")
	if got := discoverer(toolVersion).Discover(context.Background()); got.Outcome != proxy.DiscoveryNone ||
		got.DisableWpad != proxy.Off {
		t.Errorf("nothing found came back %+v", got)
	}

	if got := discoverer(toolVersion + "-other").Discover(context.Background()); got.Outcome != proxy.DiscoveryBroken {
		t.Errorf("canary: a line from another program came back %+v, want it refused", got)
	}
}

// TestADiscoveryProcessThatDiesIsOurProcessBreaking: the exit code reaches the
// sentence, and nothing about the machine is claimed.
func TestADiscoveryProcessThatDiesIsOurProcessBreaking(t *testing.T) {
	t.Setenv(discoveryVariable, "die")
	got := discoverer(toolVersion).Discover(context.Background())
	if got.Outcome != proxy.DiscoveryBroken || !strings.Contains(got.Detail, "exit code 2") {
		t.Errorf("a dead process came back %+v", got)
	}
}

// TestADiscoveryProcessPastTheDeadlineIsATimeout is the reason it is a process:
// a call nothing can stop ends with the layer's time, and the run goes on.
func TestADiscoveryProcessPastTheDeadlineIsATimeout(t *testing.T) {
	t.Setenv(discoveryVariable, "hang")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := discoverer(toolVersion).Discover(ctx)
	elapsed := time.Since(start)
	if got.Outcome != proxy.DiscoveryTimedOut {
		t.Errorf("a process past its deadline came back %+v, want a timeout", got)
	}
	if limit := 300*time.Millisecond + pacWaitDelay + 3*time.Second; elapsed > limit {
		t.Errorf("it took %v, past %v - the deadline did not end the process", elapsed, limit)
	}
}

// TestOnlyTheArgumentAloneMakesADiscoveryProcess: the argument after a URL,
// beside others or spelled differently is a command line like any other.
func TestOnlyTheArgumentAloneMakesADiscoveryProcess(t *testing.T) {
	for args, want := range map[string]bool{
		"certdoctor --wpad-discovery":                     true,
		"certdoctor --wpad-discovery --json":              false,
		"certdoctor https://example.com --wpad-discovery": false,
		"certdoctor --wpad-discovery=1":                   false,
		"certdoctor -wpad-discovery":                      false,
		"certdoctor --pac-sandbox":                        false,
	} {
		if got := isDiscovery(strings.Fields(args)); got != want {
			t.Errorf("%q: %v, want %v", args, got, want)
		}
	}
}

// TestDiscoveryIsWiredWhereWindowsCanBeAsked: the port exists on Windows and
// nowhere else, so a run elsewhere says discovery was not performed.
func TestDiscoveryIsWiredWhereWindowsCanBeAsked(t *testing.T) {
	windows := runtime.GOOS == "windows"
	if wired := liveDiscovery() != nil; wired != windows {
		t.Errorf("discovery wired: %v on %s", wired, runtime.GOOS)
	}
	if wired := liveEnvironment().discover != nil; wired != windows {
		t.Errorf("the live environment carries discovery: %v on %s", wired, runtime.GOOS)
	}
}
