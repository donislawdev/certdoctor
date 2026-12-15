// Package dotnet writes L5's rows for .NET and the two PowerShells on Windows -
// ADR170.
//
// THEY JUDGE BY THIS ACCOUNT'S STORE, SO EACH ROW TAKES THE ANSWER OF
// system-store CurrentUser. Read 2026-12-15 in dotnet/runtime main:
// SslStream.Protocol.cs builds the server's chain with new X509Chain(), which
// X509Chain.cs leaves on useMachineContext false, and ChainPal.Windows.BuildChain.cs
// then asks CertGetCertificateChain through the user chain engine.
// SslAuthenticationOptions.cs sets the default revocation mode to NoCheck, and
// HttpClientHandler.cs maps CheckCertificateRevocationList false to it.
// PowerShell 7 builds that handler in WebCmdlet/WebRequestSession.cs and sets
// nothing about revocation. Windows PowerShell 5.1 runs on .NET Framework, whose
// _SecureChannel.cs in microsoft/referencesource builds the chain the same way,
// with revocation off unless CheckCertificateRevocationList is set, and
// ServicePointManagerElement.cs defaults that to false.
//
// MEASURED BESIDE IT with probe S41 on Windows Server 2025, 2026-12-15: pwsh
// 7.7.1 on .NET 11.0.1 and PowerShell 5.1 refused five chains under a private
// root kept nowhere and accepted all five once the machine's Root store held
// it - a leaf naming no revocation list and one naming a list nobody serves
// included, both of which curl on Schannel refused. With the root in the
// machine's Root store and its bytes in this account's Disallowed store, both
// refused a leaf the root signed itself and a chain whose intermediate they
// fetched from the leaf's address - which only the user engine can do, since
// the machine engine reads none of this account's stores. A chain whose
// intermediate the server sent was still accepted there, by curl on Schannel
// too, while the row for this account refuses it - OBS264, unexplained, and a
// setup in which these rows answer wrongly.
//
// NOTHING IS STARTED AND NOTHING IS READ BUT PATH. What a .NET program trusts is
// decided by the store the platform row already judged, so the row needs only to
// know that the program is here.
package dotnet

import (
	"context"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// families are the programs this probe writes rows for, in the order the rows
// appear, each with the file it is found by on PATH.
//
// ONLY THESE THREE, decided by the owner 2026-12-15. dotnet stands for the .NET
// programs it runs, and the two PowerShells are named on their own because "will
// PowerShell connect" is the question a person asks.
var families = []struct{ runtime, file string }{
	{"dotnet", "dotnet.exe"},
	{"pwsh", "pwsh.exe"},
	{"powershell", "powershell.exe"},
}

// Probe returns the probe, or nil on a platform this one does not answer for.
//
// WINDOWS ONLY, decided by the owner 2026-12-15. On Linux .NET reads OpenSSL's
// bundle, SSL_CERT_FILE and SSL_CERT_DIR and a store of its own under
// ~/.dotnet, and on macOS the keychain, and neither was measured. A probe wired
// there and finding nothing would make the coverage note name runtimes nobody
// asked.
func Probe(source file.Source, resolve file.Resolve, alias file.AppAlias, pathDirs []string, platform string) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	if platform != "windows" {
		return nil
	}
	return func(context.Context, [][]byte) ([]report.TrustStore, error) {
		var stores []report.TrustStore
		for _, family := range families {
			for _, path := range found(source, resolve, alias, pathDirs, family.file) {
				stores = append(stores, deferring(family.runtime, path))
			}
		}
		return stores, nil
	}
}

// found is every program of one name on PATH, each once, in the order a typed
// command would search them.
//
// AN APP EXECUTION ALIAS IS ONE PROGRAM PER PACKAGE. Measured on the owner's
// machine 2026-12-15: PowerShell from the Microsoft Store puts the directory of
// its package's aliases at the front of PATH for what it starts, so a run typed
// in it reaches pwsh.exe there and again in WindowsApps itself - one pwsh. A
// file is told apart by where it really is, as Binaries does, so the two
// spellings of System32 PATH carries on that machine are one powershell.exe.
func found(source file.Source, resolve file.Resolve, alias file.AppAlias, pathDirs []string, name string) []string {
	var paths []string
	seen := map[string]bool{}
	for _, hit := range probe.OnPathOrAliases(source, alias, pathDirs, name) {
		key := "\x00" + strings.ToLower(hit.Package)
		if hit.Package == "" {
			key = probe.IdentityKey(resolve, hit.Path)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		paths = append(paths, hit.Path)
	}
	return paths
}

// deferring is the row of one program, waiting for the answer of this account's
// store - the trust layer hands it that answer once every probe has been asked.
func deferring(runtime, path string) report.TrustStore {
	return report.TrustStore{
		Runtime: runtime,
		// The path is the identity, as for curl - two of these differ by nothing
		// else a person could use to tell them apart.
		Instance:    path,
		SelectedBy:  []string{"PATH"},
		StoreForm:   report.StoreSystem,
		DefersTo:    &report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: report.InstanceCurrentUser},
		NotAssessed: "it judges by system-store CurrentUser",
	}
}
