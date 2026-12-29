package python

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// WHICH PROXY pip'S OWN SETTINGS NAME - ADR191. Python itself has none: urllib
// reads the variables and the settings of this account.
//
// SOURCE, inviolable rule 18: src/pip/_internal/configuration.py, utils/appdirs.py
// and cli/parser.py of pip 26.2.1 and platformdirs beside them, read 2026-12-24
// at https://github.com/pypa/pip/tree/26.2.1/src/pip . MEASURED the same day by
// probe S51: "pip config set global.proxy" sent pip through the proxy, over the
// variables and for an address NO_PROXY lists.
//
// THE FILES ARE READ HERE AND pip IS NOT ASKED, where the trust row asks pip
// itself. This layer runs before any certificate arrived and starts no program.

// Machine is what the entry point hands over about where these programs run.
type Machine struct {
	Platform string
	Lookup   func(string) (string, bool)
}

// Programs is the python and the pip a typed command starts, with what pip's
// settings say about a proxy.
func Programs(source file.Source, resolve file.Resolve, alias file.AppAlias, pathDirs []string, on Machine) []proxy.Program {
	var programs []proxy.Program
	pythons, pips := []string{"python3", "python"}, []string{"pip3", "pip"}
	if on.Platform == "windows" {
		pythons, pips = []string{"python.exe", "python3.exe"}, []string{"pip.exe", "pip3.exe"}
	}
	if hit, found := firstCommand(source, alias, pathDirs, pythons); found {
		programs = append(programs, proxy.Program{Name: report.RuntimePython, Path: hit.Path, Habit: proxy.HabitPython})
	}
	if hit, found := firstCommand(source, alias, pathDirs, pips); found {
		p := proxy.Program{Name: report.RuntimePip, Path: hit.Path, Habit: proxy.HabitRequests}
		r := pipReading{source: source, on: on, home: probe.AccountHome(on.Lookup, on.Platform)}
		prefix := ""
		if target := leadsTo(source, pathDirs, on.Platform, hit); hit.Package == "" && target != "" {
			prefix = r.prefixOf(resolve, target)
		}
		p.Own, p.Unread = r.proxy(prefix)
		programs = append(programs, p)
	}
	return programs
}

// firstCommand is the file a typed command starts. Windows' stand-in that opens
// the Store when no Python is installed is no Python.
func firstCommand(source file.Source, alias file.AppAlias, pathDirs, names []string) (probe.Hit, bool) {
	hits := probe.OnPathOrAliases(source, alias, pathDirs, names...)
	at := slices.IndexFunc(hits, func(hit probe.Hit) bool { return !strings.EqualFold(hit.Package, storeStandIn) })
	if at < 0 {
		return probe.Hit{}, false
	}
	return hits[at], true
}

// pipReading reads the files pip reads its settings from.
type pipReading struct {
	source file.Source
	on     Machine
	home   string
}

// prefixOf is sys.prefix of an interpreter: the virtual environment it is in, or
// the directory its installation is in.
func (r pipReading) prefixOf(resolve file.Resolve, interpreter string) string {
	above := filepath.Dir(filepath.Dir(interpreter))
	if probe.Readable(r.source, filepath.Join(above, "pyvenv.cfg")) {
		return above
	}
	installed := probe.Resolved(resolve, interpreter)
	if r.on.Platform == "windows" {
		return filepath.Dir(installed)
	}
	return filepath.Dir(filepath.Dir(installed))
}

func (r pipReading) variable(name string) string {
	value, _ := r.on.Lookup(name)
	return value
}

// proxy is the proxy pip's settings name for "pip install", or why they were not
// settled.
//
// THE SECTION OF THE COMMAND WINS OVER [global] IN ANY FILE, and the variable
// over both. Within one section the later file wins, and an empty value there
// hides the earlier files and then counts for nothing.
func (r pipReading) proxy(prefix string) (*proxy.OwnProxy, string) {
	const key, variable = "proxy", "PIP_PROXY"
	if value := r.variable(variable); value != "" {
		return &proxy.OwnProxy{Value: value, Setting: variable}, ""
	}
	found := map[string]proxy.OwnProxy{}
	files, why := r.files(prefix)
	for _, path := range files {
		text, err := probe.ReadText(r.source, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Sprintf("pip reads its settings from %s, which could not be read by this program (%v)", path, err)
		}
		read, why := probe.ReadINI(path, text)
		if why != "" {
			return nil, why
		}
		for _, section := range []string{"global", "install"} {
			if value, set := pipValue(read, section, key); set {
				found[section] = proxy.OwnProxy{Value: value, Setting: key, File: path}
			}
		}
	}
	for _, section := range []string{"install", "global"} {
		if own := found[section]; own.Value != "" {
			return &own, ""
		}
	}
	// THE FILE BESIDE AN UNKNOWN PYTHON MATTERS ONLY WHERE NO OTHER NAMED A PROXY.
	// It would win over them, and hardly anybody writes one - while without a
	// proxy this row would go on to say that pip goes past the machine's.
	return nil, why
}

// pipValue is a key of one section by any spelling pip takes for it: any case,
// and with the dashes of the command line in front.
func pipValue(read probe.INIFile, section, key string) (string, bool) {
	if value, set := read.Value(section, key); set {
		return value, true
	}
	return read.Value(section, "--"+key)
}

// files are the files pip reads, the last one winning. The sentence says one of
// them could not be named, and there are none beside it when that is the one the
// person chose, which wins over them all.
func (r pipReading) files(prefix string) (paths []string, why string) {
	name, nothing := "pip.conf", "/dev/null"
	if r.on.Platform == "windows" {
		name, nothing = "pip.ini", "nul"
	}
	named := r.variable("PIP_CONFIG_FILE")
	switch {
	case named == nothing:
		return nil, ""
	case named != "" && !probe.NamesOnePlace(named, r.on.Platform):
		return nil, fmt.Sprintf("PIP_CONFIG_FILE is %q, which depends on the directory pip is started in", named)
	}
	for _, dir := range r.machineDirectories() {
		paths = append(paths, filepath.Join(dir, name))
	}
	if named == "" || !probe.Readable(r.source, named) {
		for _, dir := range r.accountDirectories() {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	if prefix == "" {
		why = "which Python this pip belongs to is not known, so neither is the settings file beside that Python"
	} else {
		paths = append(paths, filepath.Join(prefix, name))
	}
	if named != "" {
		paths = append(paths, named)
	}
	return paths, why
}

// machineDirectories hold the settings of every account - site_config_dirs.
func (r pipReading) machineDirectories() []string {
	switch r.on.Platform {
	case "windows":
		return under([]string{firstOf(r.variable("ProgramData"), r.variable("ALLUSERSPROFILE"))}, "pip")
	case "darwin":
		return []string{"/Library/Application Support/pip"}
	}
	dirs := strings.Split(firstOf(r.variable("XDG_CONFIG_DIRS"), "/etc/xdg"), ":")
	return append(under(dirs, "pip"), "/etc")
}

// accountDirectories hold the settings of this account, the older place first.
func (r pipReading) accountDirectories() []string {
	switch r.on.Platform {
	case "windows":
		return under([]string{r.home, r.variable("APPDATA")}, "pip")
	case "darwin":
		// pip TAKES THE FIRST OF THE LAST TWO WHEN THAT DIRECTORY IS THERE, so the
		// other one is read before it and loses to it here.
		return slices.Concat(under([]string{r.home}, ".pip"), under([]string{r.home}, ".config/pip"),
			under([]string{r.home}, "Library/Application Support/pip"))
	}
	config := r.variable("XDG_CONFIG_HOME")
	if config == "" && r.home != "" {
		config = filepath.Join(r.home, ".config")
	}
	return slices.Concat(under([]string{r.home}, ".pip"), under([]string{config}, "pip"))
}

// under is one directory below each of these, with the unknown ones left out.
func under(dirs []string, name string) []string {
	var out []string
	for _, dir := range dirs {
		if dir != "" {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}

func firstOf(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
