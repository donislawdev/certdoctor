//go:build !windows

package proxyconf

import "github.com/donislawdev/certdoctor/internal/core/proxy"

// Discovers says this platform has no one place its programs' discovery starts
// from - D29 point 5: macOS has it off on every service and L2 reads that, and
// Linux has no system discovery at all. The port stays nil, and a place with
// discovery on says this run did not perform it.
const Discovers = false

// Detect answers for a process nobody should have started here.
func Detect() proxy.Discovery {
	return proxy.Discovery{Outcome: proxy.DiscoveryFailed, DisableWpad: proxy.Unasked,
		Detail: "automatic proxy discovery is asked of Windows, and this is not Windows"}
}
