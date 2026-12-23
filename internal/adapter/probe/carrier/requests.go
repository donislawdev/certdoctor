package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is what the programs built on requests and urllib3 share: the
// variables requests reads, and the rule urllib3 judges a chain by.

// sitePackages is the directory a Python keeps its packages in.
const sitePackages = "site-packages"

// requestsVariables are the two requests takes a list from, in its order -
// merge_environment_settings in src/requests/sessions.py of requests 2.34.2,
// read 2026-12-15 at https://github.com/psf/requests - and an empty one counts as
// one that is not set. Measured by S48 on the Azure CLI, gcloud and Conda.
var requestsVariables = []string{report.PipRequestsCABundle, report.PipCurlCABundle}

// requestsList is the file those variables name, or an empty decision.
//
// A FILE THAT IS NOT THERE STOPS THE PROGRAM, before it connects anywhere -
// cert_verify in adapters.py of the same release, measured by S48.
func (m machine) requestsList(program string) decision {
	for _, name := range requestsVariables {
		if value, _ := m.lookup(name); value != "" {
			return m.named(decision{list: value, by: name}, program)
		}
	}
	return decision{}
}

// named checks that a list a setting names is one this program can judge: one
// whole path, and a file that is there.
func (m machine) named(d decision, program string) decision {
	setting := d.by + inFile(d.in)
	if !probe.NamesOnePlace(d.list, m.platform) {
		return decision{why: fmt.Sprintf("%s names %q, which depends on the directory %s is started in", setting, d.list, program)}
	}
	reader, err := m.source(d.list)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return decision{why: fmt.Sprintf("%s names %s, which is not there, and %s stops on it", setting, d.list, program)}
	case err != nil:
		return decision{why: fmt.Sprintf("%s names %s, which could not be read by this program (%v)", setting, d.list, err)}
	}
	_ = reader.Close()
	return d
}

// rule is how a program ends a chain.
type rule int

const (
	// selfSignedOnly - only at a self-signed certificate of its list.
	selfSignedOnly rule = iota
	// strict - at any certificate of its list, and every certificate of the chain
	// held to OpenSSL's strict rules.
	strict
	// eitherRule - one of the two, and which is not known.
	eitherRule
)

// The releases from which urllib3 makes its connections the way Python 3.13
// does: "Added verify_flags option to create_urllib3_context with a default of
// VERIFY_X509_PARTIAL_CHAIN and VERIFY_X509_STRICT for Python 3.13+" - changes of
// urllib3 2.4.0, read 2026-12-23 at
// https://github.com/urllib3/urllib3/blob/main/CHANGES.rst, and the source of
// 2.3.0 names neither flag. Measured by S48 on both sides of the line: the Azure
// CLI on Python 3.12 refused an intermediate alone and trusted a chain breaking a
// strict rule, and the four installations on Python 3.14 did the opposite.
var (
	strictPython  = release{3, 13}
	strictUrllib3 = release{2, 4}
)

// ruleOfRequests is the rule of a program on requests, from the releases it runs
// on.
func ruleOfRequests(in install) rule {
	switch {
	case in.python.known() && in.python.before(strictPython), in.urllib3.known() && in.urllib3.before(strictUrllib3):
		return selfSignedOnly
	case in.python.known() && in.urllib3.known():
		return strict
	}
	return eitherRule
}

// judge writes what a list makes of the chain by one rule. When the rule is not
// known, both are asked, and an answer stands only when they agree.
func (m machine) judge(store *report.TrustStore, by rule, list []byte) {
	if by == strict {
		probe.VerifyStrictly(store, list, m.chain, m.now, probe.PythonStrictFlags)
		return
	}
	other := *store
	probe.VerifySelfSignedAnchors(store, list, m.chain, m.now)
	if by == selfSignedOnly {
		return
	}
	probe.VerifyStrictly(&other, list, m.chain, m.now, probe.PythonStrictFlags)
	if !sameAnswer(*store, other) {
		probe.Undetermined(store, "its Python or its urllib3 is of a release this program could not find out, and this "+
			"list gives one answer by the rules of Python 3.13 with urllib3 2.4 and later, and another by the rules before them")
	}
}

// sameAnswer says two judgements of one chain came out the same way.
func sameAnswer(a, b report.TrustStore) bool {
	if a.TrustsPresentedChain == nil || b.TrustsPresentedChain == nil {
		return a.TrustsPresentedChain == b.TrustsPresentedChain
	}
	return *a.TrustsPresentedChain == *b.TrustsPresentedChain && a.TrustFailure == b.TrustFailure
}

// rerouting are the files two packages leave beside the others, which Python runs
// at every start: from then on every program of that Python asks the platform's
// store, whatever list it carries. Microsoft tells people to put the first into
// the Azure CLI -
// https://learn.microsoft.com/azure/azure-local/manage/disconnected-operations-cli
// - so it will be met. The packages, pip-system-certs 5.3 and python-certifi-win32
// 1.6.1 from https://pypi.org, were read 2026-12-23.
var rerouting = []string{"pip_system_certs.pth", "python-certifi-win32-init.pth"}

// carrying checks that the list an installation should have is there, and that
// nothing among its packages makes the program ask somewhere else.
func (m machine) carrying(in install, packages, path string) install {
	for _, name := range rerouting {
		if added := filepath.Join(packages, name); probe.Readable(m.source, added) {
			in.why = added + " makes this program ask the platform's store in place of the list it carries, which is not " +
				"followed here, so what it makes of the chain is undetermined"
			return in
		}
	}
	if !probe.Readable(m.source, in.list) {
		in.why = "no list of authorities was found where the program that " + path + " starts keeps its own"
	}
	return in
}

// release is the first two numbers of a version, and zero when it is not known.
type release [2]int

func (r release) known() bool { return r != release{} }

func (r release) before(other release) bool {
	return r[0] < other[0] || r[0] == other[0] && r[1] < other[1]
}

// urllib3Version is the line of urllib3's _version.py that names its release, in
// the two forms read 2026-12-23: the one hatch-vcs writes, "__version__ = version
// = '2.8.0'", and the plain one of the copies gcloud and urllib3 1 carry.
var urllib3Version = regexp.MustCompile(`(?m)^__version__ = (?:version = )?['"](\d{1,4})\.(\d{1,4})`)

// urllib3Installed is the directory pip leaves beside urllib3, named by its
// release: urllib3-2.8.0.dist-info.
var urllib3Installed = regexp.MustCompile(`^urllib3-(\d{1,4})\.(\d{1,4})[0-9a-z.]*\.dist-info$`)

// urllib3In is the release of the urllib3 in a directory of packages.
//
// THE AZURE CLI FOR WINDOWS HOLDS COMPILED FILES ONLY, _version.pyc in place of
// _version.py - its archive of 2.94.1, looked at 2026-12-23 - so there the name
// of the directory pip left is what says it. Two such directories say nothing.
func (m machine) urllib3In(packages string) release {
	text, err := probe.ReadText(m.source, filepath.Join(packages, "urllib3", "_version.py"))
	if err == nil {
		return releaseFrom(urllib3Version.FindStringSubmatch(text))
	}
	dirs, _ := m.dirs(packages)
	found := release{}
	for _, dir := range dirs {
		of := releaseFrom(urllib3Installed.FindStringSubmatch(filepath.Base(dir)))
		if of.known() && found.known() {
			return release{}
		}
		if of.known() {
			found = of
		}
	}
	return found
}

// releaseFrom is the release two groups of digits name.
func releaseFrom(match []string) release {
	if match == nil {
		return release{}
	}
	major, _ := strconv.Atoi(match[1])
	minor, _ := strconv.Atoi(match[2])
	return release{major, minor}
}

// The minors of Python 3 looked for. The newest is far past any release planned,
// and asking about a file that is not there costs microseconds.
const oldestMinor, newestMinor = 6, 40

// unixPackages is the one lib/python3.N under a directory that holds this file,
// and the release its name gives. Two of them answer nothing: which one the
// program runs on cannot be told from their names.
func (m machine) unixPackages(root, holds string) (string, release) {
	found, of := "", release{}
	for minor := oldestMinor; minor <= newestMinor; minor++ {
		dir := filepath.Join(root, "lib", fmt.Sprintf("python3.%d", minor))
		if !probe.Readable(m.source, filepath.Join(dir, holds)) {
			continue
		}
		if found != "" {
			return "", release{}
		}
		found, of = dir, release{3, minor}
	}
	return found, of
}

// windowsPython is the release of the python.exe in a directory, from the
// library beside it - python314.dll for 3.14.
func (m machine) windowsPython(dir string) release {
	for minor := oldestMinor; minor <= newestMinor; minor++ {
		if probe.Readable(m.source, filepath.Join(dir, fmt.Sprintf("python3%d.dll", minor))) {
			return release{3, minor}
		}
	}
	return release{}
}
