package carrier

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file reads a settings file the way Python's configparser does, for
// gcloud's configurations and the AWS CLI's profiles - Lib/configparser.py of
// CPython's 3.14 branch, read 2026-12-23 at
// https://github.com/python/cpython/blob/3.14/Lib/configparser.py.
//
// IT IS NOT THE READER THE NODE PROBE HAS. npm's ini module takes every line,
// reads "a.b" as a nested object and keeps the last of two equal keys. This
// parser refuses a line it does not know and a key given twice, lower-cases the
// keys, joins indented lines to the one above and gives one section to all the
// others - so the same file means other things to the two of them.
//
// WHAT STOPS configparser STOPS THE PROGRAM, so it is a sentence here too. A line
// is named by its number and never quoted, because these files hold proxy
// passwords and keys - inviolable rule 17.

// iniFile is one file as configparser keeps it: the value of each key of each
// section.
type iniFile map[string]map[string]string

// everySection is the section whose keys every other one has too, by its exact
// name - an [default] is an ordinary section.
const everySection = "DEFAULT"

var (
	iniHeader = regexp.MustCompile(`^\[(.+)\]`)
	iniOption = regexp.MustCompile(`^(.*?)\s*[=:]\s*(.*)$`)
)

// readINI reads the text of one file. The sentence is why the program that reads
// it would stop, or why this program will not say what it holds.
func readINI(path, text string) (iniFile, string) {
	if !utf8.ValidString(text) {
		return nil, path + " is not UTF-8 text, and this program reads no other"
	}
	read := iniFile{}
	section, key, indent := "", "", 0
	for i, line := range iniLines(text) {
		value := strings.TrimSpace(line)
		if value == "" || value[0] == '#' || value[0] == ';' {
			continue
		}
		depth := len(line) - len(strings.TrimLeftFunc(line, unicode.IsSpace))
		if key != "" && depth > indent {
			read[section][key] += "\n" + value
			continue
		}
		indent = depth
		if header := iniHeader.FindStringSubmatch(value); header != nil {
			section, key = header[1], ""
			if read[section] != nil && section != everySection {
				return nil, fmt.Sprintf("%s holds a section twice, the second on line %d", path, i+1)
			}
			if read[section] == nil {
				read[section] = map[string]string{}
			}
			continue
		}
		option := iniOption.FindStringSubmatch(value)
		if section == "" || option == nil || option[1] == "" {
			return nil, probe.UnreadLine(path, i+1)
		}
		key = strings.ToLower(option[1])
		if _, twice := read[section][key]; twice {
			return nil, fmt.Sprintf("%s holds a key twice in one section, the second on line %d", path, i+1)
		}
		read[section][key] = option[2]
	}
	return read, ""
}

// iniLines is the text by lines, ended the three ways Python reads as one.
func iniLines(text string) []string {
	return strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text), "\n")
}

// value is what one section holds for a key, from the section every other one
// inherits when it has none of its own. A section that is not in the file holds
// nothing at all.
func (f iniFile) value(section, key string) (string, bool) {
	own, there := f[section]
	if !there || section == everySection {
		return "", false
	}
	if value, set := own[key]; set {
		return value, true
	}
	value, set := f[everySection][key]
	return value, set
}
