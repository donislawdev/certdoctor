package carrier

import (
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file finds the Azure CLI on disk and reads the one variable of its own
// that decides anything.

// azureVerificationOff switches the check off - should_disable_connection_verify
// in src/azure-cli-core/azure/cli/core/util.py of Azure CLI 2.94.1, read
// 2026-12-23 at https://github.com/Azure/azure-cli: any value that is not empty,
// "0" among them, and then every request goes out with verify off, whatever
// REQUESTS_CA_BUNDLE names. Measured by S48, all three.
const azureVerificationOff = "AZURE_CLI_DISABLE_CONNECTION_VERIFICATION"

// The three launchers Microsoft writes, each read 2026-12-23 in the package or
// the image itself. A launcher of any other shape - pip's, Homebrew's - starts a
// Python this program would have to guess at.
var (
	// azureOwnPython is the package for Debian and Ubuntu, which carries its own
	// Python under /opt/az.
	azureOwnPython = regexp.MustCompile(`(?m)^(?:[A-Z_]+=[^\s"]* +)*"\$bin_dir"(/[^\s"$]+)/bin/python3 -Im azure\.cli "\$@"$`)
	// azurePythonPath is the RPM package and Microsoft's image, which run the
	// distribution's Python on packages of their own.
	azurePythonPath = regexp.MustCompile(`(?m)^(?:[A-Z_]+=[^\s"]* +)*PYTHONPATH="\$bin_dir(/[^\s"$]+/python(3)\.(\d{1,2})/site-packages)" \$python_cmd -sm azure\.cli "\$@"$`)
	// azureWindows is the installer and the archive for Windows.
	azureWindows = regexp.MustCompile(`(?m)^\s*"%~dp0\\\.\.\\python\.exe" -IB?m azure\.cli %\*\r?$`)
)

// placeAzure finds the installation one az on PATH starts.
func (m machine) placeAzure(path string) install {
	text, err := probe.ReadText(m.source, path)
	if err != nil {
		return install{why: fmt.Sprintf("%s could not be read (%v), so which installation it starts is not known", path, err)}
	}
	dir := filepath.Dir(path)
	var in install
	packages := ""
	switch {
	case m.platform == "windows" && azureWindows.MatchString(text):
		in.root = filepath.Dir(dir)
		in.python = m.windowsPython(in.root)
		packages = filepath.Join(in.root, "Lib", "site-packages")
	case m.platform == "windows":
	case azurePythonPath.MatchString(text):
		found := azurePythonPath.FindStringSubmatch(text)
		packages = filepath.Join(dir, filepath.FromSlash(found[1]))
		in.root, in.python = packages, releaseFrom(found[1:])
	default:
		if found := azureOwnPython.FindStringSubmatch(text); found != nil {
			in.root = filepath.Join(dir, filepath.FromSlash(found[1]))
			packages, in.python = m.unixPackages(in.root, filepath.Join("site-packages", "certifi", "cacert.pem"))
			packages = filepath.Join(packages, "site-packages")
		}
	}
	if in.root == "" {
		return install{why: path + " is not a launcher of a shape this program reads, so which list of authorities it " +
			"uses is not known"}
	}
	in.list, in.urllib3 = filepath.Join(packages, "certifi", "cacert.pem"), m.urllib3In(packages)
	return m.carrying(in, packages, path)
}

func (m machine) decideAzure(install) decision {
	if value, _ := m.lookup(azureVerificationOff); value != "" {
		return decision{off: &report.VerificationOff{Setting: azureVerificationOff}, offAs: "set"}
	}
	return m.requestsList(report.RuntimeAzureCLI)
}
