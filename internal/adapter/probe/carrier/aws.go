package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file finds the AWS CLI on disk and decides which list it takes. The rules
// are in awscli/botocore of AWS CLI 2.44.7 - session.py, endpoint.py,
// configprovider.py and configloader.py - read 2026-12-23 at
// https://github.com/aws/aws-cli/tree/2.44.7/awscli/botocore, and measured by
// probe S48.
//
// THE CREDENTIALS FILE IS NEVER OPENED. The AWS CLI lays its keys over the
// profile, so a ca_bundle written there counts too - and that file holds secret
// keys, which this program has no business reading, and which software watching
// for stolen keys raises an alarm over when a strange program does. TrustSource
// says so, and so does the command offered for such a row.

const (
	awsVariable = "AWS_CA_BUNDLE"
	awsKey      = "ca_bundle"
	awsName     = "the AWS CLI"
)

// placeAWS finds the installation one aws on PATH starts. Version 2 is a frozen
// program with its files beside it, and its list among them. Version 1 is a
// Python package, installed in more ways than this program follows.
func (m machine) placeAWS(path string) install {
	dir := filepath.Dir(probe.Resolved(m.resolve, path))
	in := install{root: dir, list: filepath.Join(dir, "awscli", "botocore", "cacert.pem")}
	if !probe.Readable(m.source, in.list) {
		in.why = "no list of authorities was found where version 2 of the AWS CLI keeps its own, and this program reads " +
			"no other version"
	}
	return in
}

// decideAWS puts the four places a list can come from in order: AWS_CA_BUNDLE,
// ca_bundle of the profile, REQUESTS_CA_BUNDLE and its own. AN EMPTY VALUE IS NOT
// A MISSING ONE - the AWS CLI stops on it - _validate_verify_value in endpoint.py,
// measured by S48.
func (m machine) decideAWS(install) decision {
	if value, set := m.lookup(awsVariable); set {
		return m.awsList(decision{list: value, by: awsVariable})
	}
	profile, why := m.awsProfile()
	if why != "" {
		return decision{why: why}
	}
	if profile.list != "" || profile.by != "" {
		return m.awsList(profile)
	}
	if value, set := m.lookup(report.PipRequestsCABundle); set {
		return m.awsList(decision{list: value, by: report.PipRequestsCABundle})
	}
	return decision{}
}

func (m machine) awsList(d decision) decision {
	switch {
	case strings.TrimSpace(d.list) == "":
		return decision{why: d.by + inFile(d.in) + " is set to nothing, and " + awsName + " stops on it"}
	case manyLines(d.list):
		return decision{why: d.by + inFile(d.in) + " is written over more than one line, which is no path"}
	}
	return m.named(d, awsName)
}

// awsProfile is the ca_bundle of the profile in use, by the file that holds it.
func (m machine) awsProfile() (decision, string) {
	path, why := m.awsConfig()
	if why != "" {
		return decision{}, why
	}
	wanted, by := "default", ""
	for _, name := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE"} {
		if value, set := m.lookup(name); set {
			wanted, by = value, name
			break
		}
	}
	file := probe.INIFile{}
	text, err := probe.ReadText(m.source, path)
	switch {
	case err == nil:
		if file, why = probe.ReadINI(path, text); why != "" {
			return decision{}, why
		}
	case !errors.Is(err, fs.ErrNotExist):
		return decision{}, fmt.Sprintf("%s reads its settings from %s, which could not be read by this program (%v)", awsName, path, err)
	}
	section, why := awsSection(file, path, wanted)
	switch {
	case why != "":
		return decision{}, why
	case section == "" && by != "" && !m.awsCredentials():
		return decision{}, by + " names a profile that is not in " + path + ", and " + awsName + " stops on it"
	case section == "":
		return decision{}, ""
	}
	value, set := file.Value(section, awsKey)
	switch {
	case !set:
		return decision{}, ""
	case m.lettersUnsure(value):
		return decision{}, awsKey + " in " + path + " " + lettersUnsure
	}
	return decision{list: value, by: awsKey, in: path}, ""
}

// awsProfiles are the forms a profile's section is named in: the word profile
// and a name, plain or in quotes.
var awsProfiles = regexp.MustCompile(`^profile\S*\s+(?:"([^"\\]*)"|'([^']*)'|([^\s"'\\]+))\s*$`)

// awsSection is the section of one profile: [default] for the default one, and
// [profile name] for any. Two sections for one profile, or a name in a form this
// program does not read, is a sentence - build_profile_map in configloader.py
// splits it as a shell would.
func awsSection(file probe.INIFile, path, wanted string) (string, string) {
	found, unread := "", false
	for section := range file {
		name := section
		if section != "default" {
			if !strings.HasPrefix(section, "profile") {
				continue
			}
			parts := awsProfiles.FindStringSubmatch(section)
			if parts == nil {
				unread = true
				continue
			}
			name = parts[1] + parts[2] + parts[3]
		}
		if name != wanted {
			continue
		}
		if found != "" {
			return "", path + " holds the profile in use twice, under two spellings of its name"
		}
		found = section
	}
	if found == "" && unread {
		return "", path + " names a profile in a form this program does not read, and the one in use is not among the others"
	}
	return found, ""
}

// awsConfig is the file of settings: AWS_CONFIG_FILE with its variables and a
// leading ~ filled in, or ~/.aws/config.
func (m machine) awsConfig() (string, string) {
	return m.awsFile("AWS_CONFIG_FILE", "config")
}

func (m machine) awsFile(variable, name string) (string, string) {
	named, set := m.lookup(variable)
	if !set {
		if m.home == "" {
			return "", "the home directory " + awsName + " reads its settings from is not known here"
		}
		return filepath.Join(m.home, ".aws", name), ""
	}
	path, whole := m.underHome(m.expanded(named))
	if !whole {
		return "", fmt.Sprintf("%s is %q, which does not name one whole path, so which settings %s reads is not known here",
			variable, named, awsName)
	}
	return path, ""
}

// awsCredentials says the credentials file is there, from the names in its
// directory and without opening it. A profile named only there is one the AWS
// CLI knows.
func (m machine) awsCredentials() bool {
	path, why := m.awsFile("AWS_SHARED_CREDENTIALS_FILE", "credentials")
	if why != "" {
		return true
	}
	paths, err := m.files(filepath.Dir(path))
	return err == nil && slices.ContainsFunc(paths, func(there string) bool {
		return filepath.Base(there) == filepath.Base(path)
	})
}
