package trust

import "github.com/donislawdev/certdoctor/internal/core/report"

// wslDescriptor is the entry of the registry in descriptor.go for the store of a
// distribution in WSL - ADR179.
var wslDescriptor = Descriptor{
	ID:      report.RuntimeWSL,
	Runtime: report.RuntimeWSL,
	TrustSource: "each running WSL distribution's own CA bundle, the first on Go's list, read through wsl.exe - the " +
		"distribution takes nothing from the Windows stores, and one that is stopped is not started",
	Source: Measured,
	Evidence: "Measured 2026-12-22 with probe S46 on Windows 11 with WSL 3.0.5, in Ubuntu 26.04, Fedora 44 and Arch: " +
		"the registry lists the distributions without starting one, wsl.exe --list --running --quiet names those " +
		"running, and looking at a stopped one through the \\\\wsl$ share started it. That share also answered " +
		"that Fedora's /etc/os-release and /etc/ssl/certs do not exist, because both are links, so the files are " +
		"read by one fixed script inside the distribution. The bundle and the directories beside it are judged by " +
		"the rules of the Linux platform store. Not measured: WSL 1, and the wsl.exe Windows 10 ships.",
	FixSource: Measured,
	FixEvidence: "Measured 2026-12-22 with probe S46 on a copy of each distribution's /etc kept in memory: a " +
		"certificate appended to the bundle and copied into the folder the bundle is rebuilt from was trusted by curl " +
		"and Go at once in all three, and by every program asked after a rebuild. OpenSSL and Python in Fedora trusted " +
		"it only after update-ca-trust. A rebuild dropped a certificate that was only appended.",
}

// noSourceFolder is the sentence for a distribution with none of the folders
// this program knows.
const noSourceFolder = "no command is offered for it: this distribution has none of the folders this program knows a " +
	"distribution to rebuild its CA bundle from, so a certificate added to the bundle would be gone after the next rebuild"

// wslCaveat is what the command for a distribution leaves to know about.
//
// FEDORA AND RED HAT NEED ONE STEP MORE FOR SOME PROGRAMS. Measured by S46 in
// Fedora 44: OpenSSL and Python read a directory of hashed names there and saw
// the certificate only after update-ca-trust, and curl and Go saw it at once.
func wslCaveat(folder string) string {
	const rebuild = "rebuilding the bundle, which the distribution does when its certificates are updated, keeps this " +
		"certificate and drops any other that was only appended to the bundle"
	if folder == "/etc/pki/ca-trust/source/anchors" {
		return "programs there that read the bundle, curl among them, trust it at once, and OpenSSL and Python only " +
			"after update-ca-trust is run in the distribution as root - " + rebuild
	}
	return "programs there that read the bundle trust it the next time they start, and java, node and pip may keep " +
		"lists of their own - " + rebuild
}

// distributionName says a name is one WSL gives a distribution, so it can stand
// in a command as it is: ^[a-zA-Z0-9._-]+$ in LxssUserSession.cpp of WSL 3.0.5,
// read 2026-12-22 at https://github.com/microsoft/WSL. It comes from the
// registry, where somebody may have written anything, and a hyphen in front
// would make it a switch.
func distributionName(name string) bool {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return name != "" && name[0] != '-'
}
