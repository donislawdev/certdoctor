package main

import (
	"context"
	"os"
	"os/exec"

	"github.com/donislawdev/certdoctor/internal/adapter/proxyconf"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// discoveryArgument is the one argument that makes this program the process
// that asks Windows where its network's automatic configuration script is - D29.
const discoveryArgument = "--wpad-discovery"

// isDiscovery says whether this process was started to ask. Only the exact
// argument alone counts, so no command line a person types for a diagnosis can
// arrive here by accident - the rule isPACSandbox keeps.
func isDiscovery(args []string) bool {
	return len(args) == 2 && args[1] == discoveryArgument
}

// liveDiscovery is L2's way of asking Windows, or nil where there is nothing to
// ask - and a nil port is what tells L2 that discovery was not performed.
func liveDiscovery() func(context.Context) proxy.Discovery {
	if !proxyconf.Discovers {
		return nil
	}
	return proxyconf.Discoverer{Start: startDiscovery, Program: toolVersion}.Discover
}

// startDiscovery starts this program again as the process that asks Windows.
//
// A FILE OF ITS OWN ON execAllowlist, WITH ITS OWN ENTRY IN spawnsAllowed - the
// owner's answer 2 to D29 - rather than a second use of startPACSandbox, so each
// entry in those lists still names the one process its file starts. By the path
// os.Executable answers and never the search path, with no console of its own on
// Windows (sandboxProcess), and ended when this layer's deadline ends ctx.
func startDiscovery(ctx context.Context) (proxyconf.DiscoveryChild, error) {
	exe, err := os.Executable()
	if err != nil {
		return proxyconf.DiscoveryChild{}, err
	}
	// This binary itself with one fixed switch (D29).
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, exe, discoveryArgument)
	cmd.SysProcAttr = sandboxProcess()
	cmd.WaitDelay = pacWaitDelay
	out, err := cmd.StdoutPipe()
	if err != nil {
		return proxyconf.DiscoveryChild{}, err
	}
	if err := cmd.Start(); err != nil {
		return proxyconf.DiscoveryChild{}, err
	}
	return proxyconf.DiscoveryChild{Out: out, Wait: func() int {
		_ = cmd.Wait()
		return cmd.ProcessState.ExitCode()
	}}, nil
}

// serveDiscovery is the whole life of a discovery process. main hands it
// proxyconf.Detect, and this package's tests an answer of their own, so the
// test binary started as this process asks nobody's network.
func serveDiscovery(detect func() proxy.Discovery) int {
	return proxyconf.ServeDiscovery(os.Stdout, toolVersion, detect)
}
