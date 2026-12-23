package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file finds what Conda's ssl_verify is set to: which files Conda reads, in
// which order, and which of them wins. The order is SEARCH_PATH in
// base/constants.py, and what counts as a settings file _expand_search_path in
// common/configuration.py, both read 2026-12-23.

// userCondarc is the settings file as a home directory holds it. A directory
// Conda looks in may hold it under this name as well as without the dot.
const userCondarc = ".condarc"

// condaSetting is ssl_verify as one place sets it.
type condaSetting struct {
	set bool
	// name is the key as it is written, or the variable, and file the file that
	// holds the key.
	name, value, file string
	// null says the file gives the key no value - nothing, null or ~, which YAML
	// reads as one thing.
	null bool
	// final says Conda's own mark puts this value above every later one.
	final bool
}

// condaDirectories are the places Conda looks in, in its order, the last one
// winning. Each may hold .condarc, condarc and the directory condarc.d.
//
// CONDA_PREFIX is the environment that is active. Without it Conda works that
// directory out from CONDA_DEFAULT_ENV, which "conda activate" never sets alone,
// and that case is not followed here.
func (m machine) condaDirectories(root string) []string {
	dirs := []string{"/etc/conda", "/var/lib/conda"}
	if m.platform == "windows" {
		dirs = []string{"C:/ProgramData/conda"}
	}
	dirs = append(dirs, root)
	if named, _ := m.lookup("XDG_CONFIG_HOME"); probe.NamesOnePlace(named, m.platform) {
		dirs = append(dirs, filepath.Join(named, "conda"))
	}
	if m.home != "" {
		dirs = append(dirs, filepath.Join(m.home, ".config", "conda"), filepath.Join(m.home, ".conda"))
	}
	return dirs
}

// condaFiles are the files Conda would read, whether or not they are there.
func (m machine) condaFiles(root string) ([]string, string) {
	var files []string
	for _, dir := range m.condaDirectories(root) {
		files = append(files, m.condaFilesIn(dir)...)
	}
	if m.home != "" {
		files = append(files, filepath.Join(m.home, userCondarc))
	}
	if active, _ := m.lookup("CONDA_PREFIX"); active != "" {
		files = append(files, m.condaFilesIn(active)...)
	}
	if named, _ := m.lookup("CONDARC"); named != "" {
		path, whole := m.underHome(named)
		if !whole {
			return nil, fmt.Sprintf("CONDARC is %q, which does not name one whole path, so which settings conda reads is "+
				"not known here", named)
		}
		files = append(files, m.condaNamed(path)...)
	}
	return files, ""
}

func (m machine) condaFilesIn(dir string) []string {
	files := []string{filepath.Join(dir, userCondarc), filepath.Join(dir, "condarc")}
	return append(files, m.condaListed(filepath.Join(dir, "condarc.d"))...)
}

// condaListed are the settings files of one directory, by name, as Conda reads
// them. A directory that is not there, or cannot be listed, gives none to Conda
// either.
func (m machine) condaListed(dir string) []string {
	paths, err := m.files(dir)
	if err != nil {
		return nil
	}
	paths = slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return !condaYAML(path) })
	slices.Sort(paths)
	return paths
}

func condaYAML(name string) bool {
	return slices.Contains([]string{".yml", ".yaml"}, filepath.Ext(name))
}

// condaNamed is what CONDARC names: a file, by one of the names Conda takes, or
// a directory of them. A file by any other name is one Conda passes over.
func (m machine) condaNamed(path string) []string {
	if name := filepath.Base(path); name == userCondarc || name == "condarc" || condaYAML(name) {
		return []string{path}
	}
	return m.condaListed(path)
}

// condaSetTo is what ssl_verify is set to, the last place winning and the
// variable after every file.
//
// A VALUE MARKED #!final WINS FROM WHERE IT STANDS, and Conda's parser takes the
// mark only in exact places - measured by S48. So a file that is the only one to
// set the key is read whatever is marked, and a marked one beside another place
// is a sentence rather than a guess.
func (m machine) condaSetTo(root string) (condaSetting, string) {
	files, why := m.condaFiles(root)
	if why != "" {
		return condaSetting{}, why
	}
	var places []condaSetting
	seen := map[string]bool{}
	for _, path := range files {
		if key := probe.PathKey(path); seen[key] {
			continue
		} else {
			seen[key] = true
		}
		setting, why := m.condaFile(path)
		if why != "" {
			return condaSetting{}, why
		}
		if setting.set {
			places = append(places, setting)
		}
	}
	if value, set := m.lookup(condaVariable); set {
		value, _, _ = strings.Cut(value, "!important")
		places = append(places, condaSetting{set: true, name: condaVariable, value: strings.TrimSpace(value)})
	}
	if len(places) == 0 {
		return condaSetting{}, ""
	}
	if marked := slices.IndexFunc(places, func(s condaSetting) bool { return s.final }); marked >= 0 && len(places) > 1 {
		return condaSetting{}, places[marked].name + inFile(places[marked].file) + " is marked #!final and another place " +
			"sets it too, and which of them conda takes is not known here"
	}
	return places[len(places)-1], ""
}

// condaFile is what one settings file says about ssl_verify, by either of the
// two names Conda has for it. A file that is not there says nothing.
func (m machine) condaFile(path string) (condaSetting, string) {
	text, err := probe.ReadText(m.source, path)
	if errors.Is(err, fs.ErrNotExist) {
		return condaSetting{}, ""
	}
	if err != nil {
		return condaSetting{}, fmt.Sprintf("conda reads its settings from %s, which could not be read by this program (%v)", path, err)
	}
	top, why := probe.TopOfYAML(path, text, condaVerify, condaVerifyAlias)
	if why != "" || len(top.Words) == 0 {
		return condaSetting{}, why
	}
	if len(top.Words) > 1 {
		return condaSetting{}, path + " sets both " + condaVerify + " and " + condaVerifyAlias + ", and conda stops on it"
	}
	word := top.Words[0]
	null := !word.Quoted && slices.Contains([]string{"", "~", "null", "Null", "NULL"}, word.Value)
	return condaSetting{set: true, name: word.Key, value: word.Value, file: path, null: null,
		final: strings.HasPrefix(word.Note, "#!final")}, ""
}

// underHome is a path with a leading ~ put under the home directory, as Python's
// expanduser does, and whether it then names one place. Another account's home,
// ~name, is not one this program looks up.
func (m machine) underHome(path string) (string, bool) {
	rest, tilde := strings.CutPrefix(path, "~")
	if tilde && m.home != "" && (rest == "" || strings.ContainsAny(rest[:1], `/\`)) {
		return filepath.Join(m.home, rest), true
	}
	return path, probe.NamesOnePlace(path, m.platform)
}
