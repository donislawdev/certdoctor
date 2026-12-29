package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file finds the Google Cloud CLI on disk and reads the five of its
// properties that decide trust. The rules are in lib/googlecloudsdk/core of the
// release in Google's image, read 2026-12-23 in the image itself: requests.py,
// properties/ and configurations/.

// The properties read, by the names gcloud's own command gives them.
const (
	gcloudListFile        = "core/custom_ca_certs_file"
	gcloudVerificationOff = "auth/disable_ssl_validation"
)

// gcloudProxy are the three that together name a proxy of gcloud's own.
var gcloudProxy = []string{"proxy/type", "proxy/address", "proxy/port"}

// placeGcloud finds the installation one gcloud on PATH belongs to: the
// directory above the bin its file is really in.
func (m machine) placeGcloud(path string) install {
	bin := filepath.Dir(probe.Resolved(m.resolve, path))
	in := install{root: filepath.Dir(bin)}
	packages := filepath.Join(in.root, "lib", "third_party")
	in.list = filepath.Join(packages, "certifi", "cacert.pem")
	if !probe.Readable(m.source, in.list) {
		return install{why: path + " is not in an installation of a shape this program reads, so which list of " +
			"authorities it uses is not known"}
	}
	// CLOUDSDK_USE_GOCLOUD hands every command to a program written in Go that
	// some releases put beside this one, and Go has a list of its own.
	if value, _ := m.lookup("CLOUDSDK_USE_GOCLOUD"); value != "" && probe.Readable(m.source, filepath.Join(bin, "gocloud")) {
		in.why = "CLOUDSDK_USE_GOCLOUD is set, so another program beside gcloud answers its commands, and which list that " +
			"one uses is not known here"
		return in
	}
	in.urllib3, in.python = m.urllib3In(packages), m.gcloudPython(in.root)
	return in
}

// gcloudPython is the release of the Python that comes with gcloud, which its
// launcher starts unless CLOUDSDK_PYTHON names another one. An installation
// without it runs on whatever Python is found, and that release is not known.
func (m machine) gcloudPython(root string) release {
	if other, _ := m.lookup("CLOUDSDK_PYTHON"); other != "" {
		return release{}
	}
	if m.platform == "windows" {
		return m.windowsPython(filepath.Join(root, "platform", "bundledpython"))
	}
	_, of := m.unixPackages(filepath.Join(root, "platform", "bundledpythonunix"), "os.py")
	return of
}

// decideGcloud puts the properties and the variables of requests in order.
//
// THE VARIABLES WIN OVER BOTH PROPERTIES - measured by S48. gcloud sets its
// session's verify from the properties, and requests puts a variable in its place
// for each request, as long as the session reads the environment at all. A proxy
// of gcloud's own turns that off, and then the properties decide.
func (m machine) decideGcloud(in install) decision {
	p, why := m.gcloudProperties(in.root)
	if why != "" {
		return decision{why: why}
	}
	// THE FILE IS CHECKED FIRST BECAUSE gcloud CHECKS IT FIRST: a
	// custom_ca_certs_file that is not there stops it, whatever would win.
	var list decision
	if file, set := p.get(gcloudListFile); set {
		switch {
		case file.value == "":
			return decision{why: file.said() + " is set to nothing, and gcloud stops on it"}
		case manyLines(file.value):
			return decision{why: file.said() + " is written over more than one line, which is no path"}
		case file.file != "" && m.lettersUnsure(file.value):
			return decision{why: file.said() + " " + lettersUnsure}
		}
		if list = m.named(decision{list: file.value, by: file.name, in: file.file}, "gcloud"); list.why != "" {
			return list
		}
	}
	ownProxy, why := p.namesAProxy()
	if why != "" {
		return decision{why: why}
	}
	if !ownProxy {
		if named := m.requestsList("gcloud"); named.why != "" || named.list != "" {
			return named
		}
	}
	off, set := p.get(gcloudVerificationOff)
	switch on, known := gcloudWord(off.value); {
	case set && !known:
		return decision{why: off.said() + " is neither true nor false, and gcloud stops on it"}
	case set && on:
		return decision{off: &report.VerificationOff{Setting: off.name, File: off.file}, offAs: off.value}
	}
	return list
}

// gcloudWord reads a property that is true or false - _BooleanValidator and
// _GetBoolProperty.
func gcloudWord(value string) (on, known bool) {
	switch strings.ToLower(value) {
	case "1", "true", "on", "yes", "y":
		return true, true
	case "0", "false", "off", "no", "n", "none", "":
		return false, true
	}
	return false, false
}

// property is one value and the place it came from: a variable, or a file.
type property struct{ name, value, file string }

func (p property) said() string { return p.name + inFile(p.file) }

// gcloudPlaces is where gcloud looks for a property: a variable first, then the
// files, the first of them winning.
type gcloudPlaces struct {
	lookup func(string) (string, bool)
	paths  []string
	files  []probe.INIFile
}

// get is what one property is set to. AN EMPTY VARIABLE IS A VALUE, and hides
// what a file says - measured by S48.
func (p gcloudPlaces) get(name string) (property, bool) {
	variable := "CLOUDSDK_" + strings.ToUpper(strings.ReplaceAll(name, "/", "_"))
	if value, set := p.lookup(variable); set {
		return property{name: variable, value: value}, true
	}
	section, key, _ := strings.Cut(name, "/")
	for i, file := range p.files {
		if value, set := file.Value(section, key); set {
			return property{name: name, value: value, file: p.paths[i]}, true
		}
	}
	return property{}, false
}

// namesAProxy says the three properties name a proxy of gcloud's own -
// GetProxyProperties in http_proxy.py, which stops on some of them without the
// others.
func (p gcloudPlaces) namesAProxy() (bool, string) {
	set := 0
	for _, name := range gcloudProxy {
		if v, _ := p.get(name); v.value != "" {
			set++
		}
	}
	if set > 0 && set < len(gcloudProxy) {
		return false, "gcloud's settings name part of a proxy - proxy/type, proxy/address and proxy/port have to be " +
			"set together - and gcloud stops on it"
	}
	return set > 0, ""
}

// gcloudProperties reads the files a property may be in: the active
// configuration of this account, and the one beside the installation.
func (m machine) gcloudProperties(root string) (gcloudPlaces, string) {
	places := gcloudPlaces{lookup: m.lookup}
	var paths []string
	active, why := m.gcloudActive()
	if why != "" {
		return places, why
	}
	if active != "" {
		paths = append(paths, active)
	}
	// Only an installation gcloud's own components update is asked for its file,
	// and .install, the directory they keep their state in, marks one.
	if _, err := m.files(filepath.Join(root, ".install")); err == nil {
		paths = append(paths, filepath.Join(root, "properties"))
	}
	for _, path := range paths {
		text, err := probe.ReadText(m.source, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return places, fmt.Sprintf("gcloud reads its settings from %s, which could not be read by this program (%v)", path, err)
		}
		file, why := probe.ReadINI(path, text)
		if why == "" {
			why = references(file, path)
		}
		if why != "" {
			return places, why
		}
		places.paths, places.files = append(places.paths, path), append(places.files, file)
	}
	return places, ""
}

// references is why a file with a % sign in a value is not read. gcloud's parser
// takes one as the start of a reference to another value and stops on any other,
// in every value of the file - BasicInterpolation of configparser.
func references(file probe.INIFile, path string) string {
	for _, section := range file {
		for _, value := range section {
			if strings.Contains(value, "%") {
				return path + " holds a value with a % sign, which gcloud reads as a reference to another value, and this " +
					"program does not follow it"
			}
		}
	}
	return ""
}

// gcloudName is the shape of a configuration's name - _VALID_CONFIG_NAME_REGEX
// in configurations/named_configs.py.
var gcloudName = regexp.MustCompile(`^[a-z][-a-z0-9]*$`)

// gcloudActive is the file of the active configuration, empty when the
// configuration called NONE switches the file off.
func (m machine) gcloudActive() (string, string) {
	dir, why := m.gcloudDirectory()
	if why != "" {
		return "", why
	}
	name, by := "", "CLOUDSDK_ACTIVE_CONFIG_NAME"
	name, _ = m.lookup(by)
	if name == "" {
		by = filepath.Join(dir, "active_config")
		text, err := probe.ReadText(m.source, by)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Sprintf("%s, which names gcloud's active configuration, could not be read by this program (%v)", by, err)
		}
		name = text
	}
	switch {
	case name == "NONE":
		return "", ""
	case name == "":
		name = "default"
	case !gcloudName.MatchString(name):
		return "", by + " does not hold a name gcloud gives a configuration, so which one is active is not known"
	}
	return filepath.Join(dir, "configurations", "config_"+name), ""
}

// gcloudDirectory is where gcloud keeps this account's settings - _GetGlobalConfigDir
// in core/config.py: CLOUDSDK_CONFIG, or gcloud under the application data on
// Windows and under ~/.config elsewhere.
func (m machine) gcloudDirectory() (string, string) {
	if named, _ := m.lookup("CLOUDSDK_CONFIG"); named != "" {
		if !probe.NamesOnePlace(named, m.platform) {
			return "", fmt.Sprintf("CLOUDSDK_CONFIG is %q, which depends on the directory gcloud is started in", named)
		}
		return named, ""
	}
	parent := filepath.Join(m.home, ".config")
	if m.platform == "windows" {
		parent, _ = m.lookup("APPDATA")
	} else if m.home == "" {
		parent = ""
	}
	if !probe.NamesOnePlace(parent, m.platform) {
		return "", "the directory gcloud reads its settings from is not known here"
	}
	return filepath.Join(parent, "gcloud"), ""
}
