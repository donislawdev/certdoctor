package carrier

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file finds Conda on disk and decides what its ssl_verify comes to. Where
// Conda looks for that setting is in condarc.go. Read 2026-12-23 in conda 26.9 at
// https://github.com/conda/conda/tree/main/conda - base/context.py,
// base/constants.py, common/configuration.py, auxlib/type_coercion.py and
// gateways/connection/session.py - and each value below was then put to Conda's
// own code by probe S48.

// The names of the one setting that decides, and the variable for it.
const (
	condaVerify      = "ssl_verify"
	condaVerifyAlias = "verify_ssl"
	condaVariable    = "CONDA_SSL_VERIFY"
	condaTruststore  = "truststore"
)

// condaFirstLine is the first line of the script a Conda installation puts on
// PATH: the Python of that installation, by its whole path.
var condaFirstLine = regexp.MustCompile(`^#!(/[^\s]*)/bin/python\r?\n`)

// condaWindows are the directories of an installation that hold a launcher, each
// as deep under it as its name is long.
var condaWindows = [][]string{{"condabin"}, {"Scripts"}, {"Library", "bin"}}

// placeConda finds the installation one conda on PATH belongs to.
func (m machine) placeConda(path string) install {
	var in install
	packages := ""
	if m.platform == "windows" {
		if in.root = condaRootOf(filepath.Dir(path)); in.root != "" {
			in.python, packages = m.windowsPython(in.root), filepath.Join(in.root, "Lib", "site-packages")
		}
	} else {
		text, err := probe.ReadText(m.source, path)
		if err != nil {
			return install{why: fmt.Sprintf("%s could not be read (%v), so which installation it starts is not known", path, err)}
		}
		if first := condaFirstLine.FindStringSubmatch(text); first != nil {
			in.root = filepath.FromSlash(first[1])
			packages, in.python = m.unixPackages(in.root, filepath.Join("site-packages", "urllib3", "_version.py"))
			packages = filepath.Join(packages, "site-packages")
		}
	}
	if in.root == "" {
		return install{why: path + " is not a launcher of a shape this program reads, so which list of authorities it " +
			"uses is not known"}
	}
	in.urllib3 = m.urllib3In(packages)
	// TWO PLACES, BY WHO BUILT THE certifi PACKAGE: Anaconda's carries a list, and
	// conda-forge's points at the one of its ca-certificates package. Seen
	// 2026-12-23 in Miniconda and in Miniforge, and measured by S48 in both.
	in.list = filepath.Join(packages, "certifi", "cacert.pem")
	if !probe.Readable(m.source, in.list) {
		in.list = filepath.Join(in.root, m.condaOpenSSL(), "cacert.pem")
	}
	return m.carrying(in, packages, path)
}

// condaOpenSSL is the directory of an installation its OpenSSL keeps
// certificates in.
func (m machine) condaOpenSSL() string {
	if m.platform == "windows" {
		return filepath.Join("Library", "ssl")
	}
	return "ssl"
}

// condaRootOf is the installation a launcher's directory is part of, or empty.
func condaRootOf(dir string) string {
	for _, tail := range condaWindows {
		root := dir
		for _, name := range slices.Backward(tail) {
			if !strings.EqualFold(filepath.Base(root), name) {
				root = ""
				break
			}
			root = filepath.Dir(root)
		}
		if root != "" {
			return root
		}
	}
	return ""
}

// decideConda puts ssl_verify and the variables of requests in order.
//
// THE VARIABLES WIN OVER EVERYTHING BUT truststore - measured by S48: Conda hands
// its value to the session, and requests puts a variable in its place for each
// request, ssl_verify: false included. truststore is a context of its own, which
// takes the named file beside what the platform trusts.
//
// Conda CHECKS ITS VALUE FIRST, so a file that is not there stops it whatever
// would win - measured by S48.
func (m machine) decideConda(in install) decision {
	setting, why := m.condaSetTo(in.root)
	if why != "" {
		return decision{why: why}
	}
	own := decision{}
	if setting.set {
		own = m.condaValue(setting)
	}
	if own.why != "" {
		return own
	}
	named := m.requestsList("conda")
	switch {
	case named.why != "":
		return named
	case own.truststore != "":
		own.list, own.by = named.list, named.by
		return own
	case named.list != "":
		return named
	}
	return own
}

// condaValue is what one value of ssl_verify comes to - boolify in
// auxlib/type_coercion.py, and ssl_verify_validate in base/context.py: a word for
// true or false, a number, the word truststore, or a file or directory that is
// there.
func (m machine) condaValue(s condaSetting) decision {
	said := s.name + inFile(s.file)
	value := m.expanded(s.value)
	off := decision{off: &report.VerificationOff{Setting: s.name, File: s.file}, offAs: s.value}
	if s.null || value == "" {
		// A key with nothing after it, null and ~ are all false to Conda.
		off.offAs = "set to nothing"
	}
	switch word := strings.ToLower(strings.TrimSpace(value)); {
	case s.null, slices.Contains([]string{"false", "off", "n", "no", "non", "none", ""}, word):
		return off
	case slices.Contains([]string{"true", "yes", "on", "y"}, word):
		return decision{}
	case value == condaTruststore:
		return decision{truststore: s.name}
	case condaNumber.MatchString(word):
		if number, err := strconv.ParseFloat(word, 64); err == nil && number == 0 {
			return off
		}
		return decision{}
	case !probe.NamesOnePlace(value, m.platform):
		return decision{why: said + " is neither true, false nor truststore, and it does not name one whole path"}
	}
	return m.named(decision{list: value, by: s.name, in: s.file}, "conda")
}

// condaNumber is a number in the two forms anybody would write for a switch.
// Conda reads every form Python does, and a value in any other one is no path
// either, so it is a sentence.
var condaNumber = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
