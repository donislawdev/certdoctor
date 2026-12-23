package carrier

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is the installations the tests ask about, with the launchers and the
// layout seen in the images and packages of probe S48, 2026-12-23.

const debianAz = `#!/usr/bin/env bash
bin_dir=` + "`" + `cd "$(dirname "$BASH_SOURCE[0]")"; pwd` + "`" + `
AZ_INSTALLER=DEB "$bin_dir"/../../opt/az/bin/python3 -Im azure.cli "$@"
`

const rpmAz = `#!/usr/bin/env bash
bin_dir=` + "`" + `cd "$(dirname "$BASH_SOURCE[0]")"; pwd` + "`" + `
python_cmd=python3
if command -v python3.12 &>/dev/null; then python_cmd=python3.12; fi
AZ_INSTALLER=RPM PYTHONPATH="$bin_dir/../lib64/az/lib/python3.12/site-packages" $python_cmd -sm azure.cli "$@"
`

const windowsAz = "::\r\n:: Microsoft Azure CLI\r\n::\r\n\r\n@IF EXIST \"%~dp0\\..\\python.exe\" (\r\n" +
	"  SET AZ_INSTALLER=ZIP\r\n  \"%~dp0\\..\\python.exe\" -IBm azure.cli %*\r\n) ELSE (\r\n" +
	"  echo Failed to load python executable.\r\n  exit /b 1\r\n)\r\n"

const urllib3Of2026 = "version: str\n__version__: str\n\n__version__ = version = '2.8.0'\n__version_tuple__ = (2, 8, 0)\n"

// The lists each installation carries.
const (
	debianAzList  = "/opt/az/lib/python3.14/site-packages/certifi/cacert.pem"
	rpmAzList     = "/usr/lib64/az/lib/python3.12/site-packages/certifi/cacert.pem"
	windowsAzList = "C:/az/Lib/site-packages/certifi/cacert.pem"
	gcloudList    = "/usr/lib/google-cloud-sdk/lib/third_party/certifi/cacert.pem"
	windowsGcList = "C:/sdk/lib/third_party/certifi/cacert.pem"
	condaList     = "/opt/conda/ssl/cacert.pem"
	windowsCdList = "C:/conda/Library/ssl/cacert.pem"
	awsOwnList    = "/usr/local/aws-cli/v2/2.44.7/dist/awscli/botocore/cacert.pem"
	windowsAwList = "C:/aws/awscli/botocore/cacert.pem"
)

// The two files the settings of the cases name.
const rootPEM, otherPEM = "/etc/ssl/root.pem", "/etc/ssl/other.pem"

func onLinux(b bench, files map[string]string, dirs ...string) world {
	w := world{disk: disk{files: map[string]string{}}, platform: "linux", vars: []string{"HOME=/home/jdoe"}}
	for _, dir := range dirs {
		w.dirs = append(w.dirs, p(dir))
	}
	return w.with(map[string]string{rootPEM: pemOf(b.root), otherPEM: pemOf(b.other)}).with(files)
}

func onWindows(b bench, files map[string]string, dirs ...string) world {
	w := onLinux(b, files, dirs...)
	w.platform = "windows"
	w.vars = []string{"USERPROFILE=C:/Users/jdoe", "APPDATA=C:/Users/jdoe/AppData/Roaming"}
	return w.with(map[string]string{"C:/certs/root.pem": pemOf(b.root), "C:/certs/other.pem": pemOf(b.other)})
}

func debianAzure(b bench) world {
	return onLinux(b, map[string]string{"/usr/bin/az": debianAz, debianAzList: pemOf(b.other),
		"/opt/az/lib/python3.14/site-packages/urllib3/_version.py": urllib3Of2026}, "/usr/bin")
}

func rpmAzure(b bench) world {
	return onLinux(b, map[string]string{"/usr/bin/az": rpmAz, rpmAzList: pemOf(b.other),
		"/usr/lib64/az/lib/python3.12/site-packages/urllib3/_version.py": urllib3Of2026}, "/usr/bin")
}

// windowsAzUrllib3 is what names the release of urllib3 in the archive for
// Windows, which has no _version.py - looked at 2026-12-23.
const windowsAzUrllib3 = "C:/az/Lib/site-packages/urllib3-"

func windowsAzure(b bench) world {
	return onWindows(b, map[string]string{"C:/az/bin/az.cmd": windowsAz, "C:/az/python314.dll": "MZ",
		windowsAzList: pemOf(b.other), windowsAzUrllib3 + "2.8.0.dist-info/METADATA": "x"}, "C:/az/bin")
}

func linuxGcloud(b bench) world {
	w := onLinux(b, map[string]string{"/usr/bin/gcloud": "#!/bin/sh\n", gcloudList: pemOf(b.other),
		"/usr/lib/google-cloud-sdk/lib/third_party/urllib3/_version.py":             urllib3Of2026,
		"/usr/lib/google-cloud-sdk/platform/bundledpythonunix/lib/python3.14/os.py": "#\n",
		"/usr/lib/google-cloud-sdk/.install/core.manifest":                          "bin/gcloud\n",
	}, "/usr/bin")
	w.links = map[string]string{p("/usr/bin/gcloud"): p("/usr/lib/google-cloud-sdk/bin/gcloud")}
	return w
}

func windowsGcloud(b bench) world {
	return onWindows(b, map[string]string{"C:/sdk/bin/gcloud.cmd": "@echo off\r\n", windowsGcList: pemOf(b.other),
		"C:/sdk/lib/third_party/urllib3/_version.py":  urllib3Of2026,
		"C:/sdk/platform/bundledpython/python314.dll": "MZ",
	}, "C:/sdk/bin")
}

func linuxConda(b bench) world {
	return onLinux(b, map[string]string{"/opt/conda/bin/conda": "#!/opt/conda/bin/python\n# -*- coding: utf-8 -*-\n",
		condaList: pemOf(b.other), "/opt/conda/ssl/cert.pem": pemOf(b.other),
		"/opt/conda/lib/python3.14/site-packages/urllib3/_version.py": urllib3Of2026}, "/opt/conda/bin")
}

func windowsConda(b bench) world {
	return onWindows(b, map[string]string{"C:/conda/condabin/conda.bat": "@echo off\r\n",
		"C:/conda/Scripts/conda.exe": "MZ", "C:/conda/Library/bin/conda.bat": "@echo off\r\n",
		windowsCdList: pemOf(b.other), "C:/conda/python314.dll": "MZ",
		"C:/conda/Lib/site-packages/urllib3/_version.py": urllib3Of2026},
		"C:/conda/condabin", "C:/conda/Scripts", "C:/conda/Library/bin")
}

func linuxAWS(b bench) world {
	w := onLinux(b, map[string]string{"/usr/local/bin/aws": "\x7fELF", awsOwnList: pemOf(b.other)}, "/usr/local/bin")
	w.links = map[string]string{p("/usr/local/bin/aws"): p("/usr/local/aws-cli/v2/2.44.7/dist/aws")}
	return w
}

func windowsAWS(b bench) world {
	return onWindows(b, map[string]string{"C:/aws/aws.exe": "MZ", windowsAwList: pemOf(b.other)}, "C:/aws")
}

// requestsCases are what every program on requests does with a machine, each
// measured by S48 on the Azure CLI, gcloud and Conda. own is its own list.
func requestsCases(own string) []probeCase {
	return []probeCase{
		{name: "nothing set", want: want{answer: refuses, path: own}},
		{name: "the root in its own list", own: "root", want: want{answer: trusts, path: own}},
		{name: "a file REQUESTS_CA_BUNDLE names", vars: []string{"REQUESTS_CA_BUNDLE=" + rootPEM},
			want: want{answer: trusts, path: rootPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
		{name: "that file replaces its own list", own: "root", vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM},
			want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
		{name: "a file CURL_CA_BUNDLE names", vars: []string{"CURL_CA_BUNDLE=" + rootPEM},
			want: want{answer: trusts, path: rootPEM, by: []string{"CURL_CA_BUNDLE"}}},
		{name: "REQUESTS_CA_BUNDLE before CURL_CA_BUNDLE",
			vars: []string{"CURL_CA_BUNDLE=" + rootPEM, "REQUESTS_CA_BUNDLE=" + otherPEM},
			want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
		{name: "an empty REQUESTS_CA_BUNDLE is passed over",
			vars: []string{"REQUESTS_CA_BUNDLE=", "CURL_CA_BUNDLE=" + rootPEM},
			want: want{answer: trusts, path: rootPEM, by: []string{"CURL_CA_BUNDLE"}}},
		{name: "a file that is not there stops it", own: "root", vars: []string{"REQUESTS_CA_BUNDLE=/etc/ssl/gone.pem"},
			want: want{answer: unknown, says: "/etc/ssl/gone.pem, which is not there, and "}},
		{name: "a file this program may not open", vars: []string{"REQUESTS_CA_BUNDLE=" + rootPEM}, shut: rootPEM,
			want: want{answer: unknown, says: "could not be read by this program (blocked by a test)"}},
		{name: "a relative path", vars: []string{"REQUESTS_CA_BUNDLE=root.pem"},
			want: want{answer: unknown, says: `names "root.pem", which depends on the directory `}},
		{name: "SSL_CERT_FILE means nothing to it", vars: []string{"SSL_CERT_FILE=" + rootPEM},
			want: want{answer: refuses, path: own}},
		{name: "its own list cannot be read to the end", stuck: own,
			want: want{answer: unknown, says: "could not be read by this program"}},
		{name: "a list holding no certificate", own: "junk", want: want{answer: refuses, path: own}},
	}
}

// strictCases are the two rules urllib3 has had since 2.4.0 on Python 3.13 and
// later, measured by S48 on both sides of that line.
func strictCases(own, inter, loose string) []probeCase {
	return []probeCase{
		{name: "an intermediate alone in its list", own: "inter", want: want{answer: inter}},
		{name: "a server's certificate naming no authority key", own: "root", loose: true, want: want{answer: loose}},
	}
}

func TestAProgramOnRequestsReadsTheListItIsGiven(t *testing.T) {
	b := newBench(t)
	for _, program := range []struct {
		name         string
		on           world
		list         string
		inter, loose string
	}{
		{"the Azure CLI from the package for Debian", debianAzure(b), debianAzList, trusts, refuses},
		{"the Azure CLI from the RPM package", rpmAzure(b), rpmAzList, refuses, trusts},
		{"gcloud", linuxGcloud(b), gcloudList, trusts, refuses},
		{"conda", linuxConda(b), condaList, trusts, refuses},
	} {
		t.Run(program.name, func(t *testing.T) {
			runs(t, b, program.on, program.list, requestsCases(program.list))
			runs(t, b, program.on, program.list, strictCases(program.list, program.inter, program.loose))
		})
	}
}

// ON WINDOWS THE RULES ARE THE SAME AND THE PLACES ARE NOT - measured by S48 on
// Windows Server 2025.
func TestTheProgramsAreFoundOnWindows(t *testing.T) {
	b := newBench(t)
	for _, program := range []struct {
		name, runtime, instance, list string
		on                            world
	}{
		{"the Azure CLI", report.RuntimeAzureCLI, "C:/az/bin/az.cmd", windowsAzList, windowsAzure(b)},
		{"gcloud", report.RuntimeGcloud, "C:/sdk/bin/gcloud.cmd", windowsGcList, windowsGcloud(b)},
		{"three launchers of one conda", report.RuntimeConda, "C:/conda/condabin/conda.bat", windowsCdList, windowsConda(b)},
		{"the AWS CLI", report.RuntimeAWSCLI, "C:/aws/aws.exe", windowsAwList, windowsAWS(b)},
	} {
		t.Run(program.name, func(t *testing.T) {
			runs(t, b, program.on, program.list, []probeCase{
				{name: "nothing set", want: want{answer: refuses, path: program.list}},
				{name: "the root in its own list", own: "root", want: want{answer: trusts, path: program.list}},
				{name: "a file REQUESTS_CA_BUNDLE names", vars: []string{"REQUESTS_CA_BUNDLE=C:/certs/root.pem"},
					want: want{answer: trusts, path: "C:/certs/root.pem", by: []string{"REQUESTS_CA_BUNDLE"}}},
			})
			w := program.on
			w.chain = [][]byte{b.leaf, b.inter}
			if row := w.row(t); row.Runtime != program.runtime || row.Instance != p(program.instance) {
				t.Errorf("the row is of %s at %s, want %s at %s", row.Runtime, row.Instance, program.runtime, program.instance)
			}
		})
	}
}

// THE AZURE CLI READS ONE VARIABLE AS A SWITCH, and any text in it is on - 0
// and false too, measured by S48.
func TestTheAzureCLIIsSwitchedOffByAnyText(t *testing.T) {
	b := newBench(t)
	var cases []probeCase
	for _, text := range []string{"1", "0", "false"} {
		cases = append(cases, probeCase{name: text, vars: []string{azureVerificationOff + "=" + text},
			want: want{answer: notAny, says: "AZURE_CLI_DISABLE_CONNECTION_VERIFICATION is set, so azure-cli accepts"}})
	}
	runs(t, b, debianAzure(b), debianAzList, append(cases, probeCase{name: "nothing",
		vars: []string{azureVerificationOff + "="}, want: want{answer: refuses, path: debianAzList}}))
}

// A LAUNCHER THIS PROGRAM DOES NOT KNOW IS A SENTENCE - guessing at the Python
// behind it would name a list the program may never open.
func TestAnInstallationOfAnotherShapeIsNotGuessedAt(t *testing.T) {
	b := newBench(t)
	twice := map[string]string{"/opt/az/lib/python3.13/site-packages/certifi/cacert.pem": pemOf(b.root)}
	for _, c := range []struct {
		name  string
		on    world
		files map[string]string
		stuck string
		says  string
	}{
		{"an az from pip", debianAzure(b), map[string]string{"/usr/bin/az": "#!/usr/bin/python3\nimport sys\n"}, "",
			"is not a launcher of a shape this program reads"},
		{"an az that is no batch file of Microsoft's", windowsAzure(b),
			map[string]string{"C:/az/bin/az.cmd": "@py -m azure.cli %*\r\n"}, "", "is not a launcher of a shape"},
		{"an az that cannot be read to the end", debianAzure(b), nil, "/usr/bin/az", "could not be read (blocked by a test)"},
		{"two Pythons in one az", debianAzure(b), twice, "", "no list of authorities was found"},
		{"an az without its list", debianAzure(b), map[string]string{debianAzList: ""}, "", "no list of authorities was found"},
		{"a gcloud that is somebody's script", linuxGcloud(b), map[string]string{gcloudList: ""}, "",
			"is not in an installation of a shape this program reads"},
		{"a conda without a Python of its own", linuxConda(b),
			map[string]string{"/opt/conda/bin/conda": "#!/usr/bin/env python3\n"}, "", "is not a launcher of a shape"},
		{"a conda that cannot be read to the end", linuxConda(b), nil, "/opt/conda/bin/conda",
			"could not be read (blocked by a test)"},
		{"a conda without its list", linuxConda(b), map[string]string{condaList: ""}, "", "no list of authorities was found"},
		{"version 1 of the AWS CLI", linuxAWS(b), map[string]string{awsOwnList: ""}, "", "this program reads no other version"},
		{"an az that asks the platform through a package", debianAzure(b),
			map[string]string{"/opt/az/lib/python3.14/site-packages/pip_system_certs.pth": "import os\n"}, "",
			"makes this program ask the platform's store"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := c.on.with(c.files)
			w.chain, w.stuck = [][]byte{b.leaf, b.inter}, map[string]bool{p(c.stuck): true}
			row := w.row(t)
			if answer(row) != unknown || !strings.Contains(row.NotAssessed, c.says) || row.StorePath != "" {
				t.Errorf("got %s about %q saying %q, want no answer, no file and %q", answer(row), row.StorePath,
					row.NotAssessed, c.says)
			}
		})
	}
}

// Two launchers of one installation are one row, and two installations are two.
func TestARowIsAnInstallationNotALauncher(t *testing.T) {
	b := newBench(t)
	w := windowsConda(b).with(map[string]string{"C:/other/condabin/conda.bat": "@echo off\r\n",
		"C:/other/Library/ssl/cacert.pem": pemOf(b.root), "C:/tools/conda.bat": "@echo off\r\n", "C:/tools/conda.exe": "MZ"})
	w.dirs = append(w.dirs, p("C:/other/condabin"), p("C:/tools"))
	w.chain = [][]byte{b.leaf, b.inter}
	var got []string
	for _, row := range w.rows(t) {
		got = append(got, strings.ReplaceAll(row.Instance, `\`, "/")+" "+answer(row))
	}
	// The second one does not say which Python it has, and trusts by both rules.
	want := "C:/conda/condabin/conda.bat N, C:/other/condabin/conda.bat T, C:/tools/conda.bat ?, C:/tools/conda.exe ?"
	if strings.Join(got, ", ") != want {
		t.Errorf("got %s, want %s", strings.Join(got, ", "), want)
	}
	if rows := (world{platform: "linux"}).rows(t); len(rows) != 0 {
		t.Errorf("a machine with none of these programs has rows: %+v", rows)
	}
}

// WHEN THE RELEASE IS NOT KNOWN BOTH RULES ARE ASKED, and an answer stands only
// when they agree.
func TestAnUnknownPythonIsJudgedByBothRules(t *testing.T) {
	b := newBench(t)
	noPython := map[string]string{"/usr/lib/google-cloud-sdk/platform/bundledpythonunix/lib/python3.14/os.py": ""}
	oldUrllib3 := map[string]string{
		"/usr/lib/google-cloud-sdk/lib/third_party/urllib3/_version.py": "# This file is protected\n__version__ = \"1.26.20\"\n"}
	differ := "gives one answer by the rules of Python 3.13 with urllib3 2.4 and later"
	runs(t, b, linuxGcloud(b).with(noPython), gcloudList, []probeCase{
		{name: "both trust", own: "root", want: want{answer: trusts, path: gcloudList}},
		{name: "both refuse", want: want{answer: refuses, path: gcloudList}},
		{name: "an intermediate alone", own: "inter", want: want{answer: unknown, says: differ}},
		{name: "a certificate breaking a strict rule", own: "root", loose: true, want: want{answer: unknown, says: differ}},
		{name: "an intermediate and nothing else", files: holding(gcloudList, pemOf(b.inter)),
			want: want{answer: unknown, says: differ}},
		{name: "urllib3 before 2.4 settles it", own: "inter", files: oldUrllib3, want: want{answer: refuses}},
	})
	noNumber := holding("/usr/lib/google-cloud-sdk/lib/third_party/urllib3/_version.py", "version = 'dev'\n")
	runs(t, b, linuxGcloud(b).with(noNumber), gcloudList, []probeCase{
		{name: "a urllib3 that names no release", own: "inter", want: want{answer: unknown, says: differ}},
	})
	runs(t, b, windowsAzure(b), windowsAzList, []probeCase{
		{name: "the directory pip left names it", own: "inter", want: want{answer: trusts, path: windowsAzList}},
		{name: "by an old release", own: "inter", files: map[string]string{windowsAzUrllib3 + "2.8.0.dist-info/METADATA": "",
			windowsAzUrllib3 + "1.26.20.dist-info/METADATA": "x"}, want: want{answer: refuses}},
		{name: "two of them", own: "inter", files: holding(windowsAzUrllib3+"1.26.20.dist-info/METADATA", "x"),
			want: want{answer: unknown, says: differ}},
		{name: "none of them", own: "inter", files: holding(windowsAzUrllib3+"2.8.0.dist-info/METADATA", ""),
			want: want{answer: unknown, says: differ}},
	})
	runs(t, b, linuxGcloud(b).set("CLOUDSDK_PYTHON=/usr/bin/python3"), gcloudList, []probeCase{
		{name: "CLOUDSDK_PYTHON names another Python", own: "inter", want: want{answer: unknown, says: differ}},
	})
}
