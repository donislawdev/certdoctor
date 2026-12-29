package java

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// WHICH PROXY JAVA IS TOLD TO USE - ADR191. It reads no HTTPS_PROXY. It has
// properties of its own, given as options or in a file of its installation.
//
// SOURCE, inviolable rule 18: select in DefaultProxySelector.java and
// NetProperties.java of OpenJDK 21, read 2026-12-24 at
// https://github.com/openjdk/jdk21u/tree/master/src/java.base/share/classes/sun/net .
// How the variables with options are taken apart is parse_options_buffer in
// src/hotspot/share/runtime/arguments.cpp and JLI_AddArgsFromEnvVar in
// src/java.base/share/native/libjli/args.c there. MEASURED the same day by probe
// S51 with OpenJDK 21: the proxy, and the switch to the settings of Windows, both
// given in JAVA_TOOL_OPTIONS.

// The properties that decide, and what each address goes without a proxy for
// when http.nonProxyHosts is not set.
const (
	followsSystem     = "java.net.useSystemProxies"
	nonProxyHosts     = "http.nonProxyHosts"
	alwaysWithoutOnes = "localhost|127.*|[::1]|0.0.0.0|[::0]"
)

// optionVariables hold options for every java started, the last one winning. The
// middle one is the launcher's, which Java 8 does not have.
var optionVariables = []string{"JAVA_TOOL_OPTIONS", newerLauncher, "_JAVA_OPTIONS"}

const newerLauncher = "JDK_JAVA_OPTIONS"

// Programs is the java a typed command starts, with what its options and its
// installation say about proxies for the target.
func Programs(source file.Source, resolve file.Resolve, pathDirs []string, platform string,
	lookup func(string) (string, bool), target probe.Target) []proxy.Program {
	hits := probe.OnPath(source, pathDirs, "java.exe", "java")
	if len(hits) == 0 {
		return nil
	}
	p := proxy.Program{Name: "java", Path: hits[0].Path, Habit: proxy.HabitJava}
	home := filepath.Dir(filepath.Dir(probe.Resolved(resolve, hits[0].Path)))
	read, why := propertiesOf(source, home, lookup)
	if why != "" {
		p.Unread = why
		return []proxy.Program{p}
	}
	scheme, _, _ := strings.Cut(target.URL, "://")
	p.Own = read.proxyFor(scheme)
	switch follows := read[followsSystem]; {
	case p.Own != nil:
		p.Exceptions = read.exceptions()
	case !strings.EqualFold(follows.value, "true"):
	case platform != "windows" && platform != "darwin":
		p.Unread = followsSystem + " is on, and the desktop settings Java asks on this platform are not read here"
	default:
		p.Follows = true
	}
	return []proxy.Program{p}
}

// property is one value and where it was given: the variable, or the file.
type property struct{ value, setting, file string }

// properties are the ones Java's own code asks for, by name.
type properties map[string]property

// propertiesOf reads the file of the installation and then the options over it.
func propertiesOf(source file.Source, home string, lookup func(string) (string, bool)) (properties, string) {
	read := properties{}
	path, launcherReads := "", false
	for _, place := range []struct {
		parts []string
		newer bool
	}{{[]string{"conf"}, true}, {[]string{"lib"}, false}, {[]string{"jre", "lib"}, false}} {
		at := filepath.Join(append(append([]string{home}, place.parts...), "net.properties")...)
		if readable(source, at) {
			path, launcherReads = at, place.newer
			break
		}
	}
	if path == "" {
		return nil, "the installation this java belongs to was not found beside it, so the net.properties file it reads " +
			"is not known"
	}
	text, err := probe.ReadText(source, path)
	if err != nil {
		return nil, fmt.Sprintf("Java reads %s, which could not be read by this program (%v)", path, err)
	}
	if why := read.fromFile(path, text); why != "" {
		return nil, why
	}
	for _, variable := range optionVariables {
		held, _ := lookup(variable)
		if held == "" || variable == newerLauncher && !launcherReads {
			continue
		}
		if why := read.fromOptions(variable, held); why != "" {
			return nil, why
		}
	}
	return read, ""
}

// asked says a property is one of those that decide.
func asked(name string) bool {
	return name == followsSystem || name == nonProxyHosts || strings.HasSuffix(name, "roxyHost") ||
		strings.HasSuffix(name, "roxyPort")
}

// fromFile reads the lines of net.properties. A line that ends in a backslash
// goes on in the next one, and neither is followed when it is one of those that
// decide.
func (p properties) fromFile(path, text string) string {
	joined := false
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		partOfTheLast := joined
		joined = strings.HasSuffix(line, `\`) && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "!")
		if partOfTheLast || line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		name, value := line, ""
		if at := strings.IndexAny(line, "=: \t"); at >= 0 {
			name = line[:at]
			value = strings.TrimLeft(line[at:], " \t")
			if value != "" && (value[0] == '=' || value[0] == ':') {
				value = strings.TrimLeft(value[1:], " \t")
			}
		}
		switch {
		case !asked(name):
		case strings.Contains(line, `\`):
			return probe.UnreadLine(path, i+1)
		default:
			p[name] = property{value: value, setting: name, file: path}
		}
	}
	return ""
}

// fromOptions reads the -D options out of one variable.
func (p properties) fromOptions(variable, held string) string {
	words, ok := optionWords(held)
	if !ok {
		return variable + " holds a quote that is not closed, and Java stops on it"
	}
	for _, word := range words {
		if strings.HasPrefix(word, "@") || strings.HasPrefix(word, "-XX:VMOptionsFile") {
			return variable + " names a file with more options, which this program does not follow"
		}
		given, isProperty := strings.CutPrefix(word, "-D")
		name, value, _ := strings.Cut(given, "=")
		if isProperty && asked(name) {
			p[name] = property{value: value, setting: variable}
		}
	}
	return ""
}

// optionWords takes a variable apart the way Java does: at white space, with
// either kind of quote keeping what is in it together, and no other sign meaning
// anything.
func optionWords(held string) (words []string, closed bool) {
	word, begun, quote := strings.Builder{}, false, rune(0)
	for _, r := range held {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, begun = r, true
		case quote == 0 && unicode.IsSpace(r):
			if begun {
				words = append(words, word.String())
			}
			word.Reset()
			begun = false
		default:
			word.WriteRune(r)
			begun = true
		}
	}
	if begun {
		words = append(words, word.String())
	}
	return words, quote == 0
}

// proxyFor is the proxy the properties name for one scheme: its own first, then
// the one for every scheme, then a SOCKS one.
func (p properties) proxyFor(scheme string) *proxy.OwnProxy {
	usual := map[string]string{"http": "80", "https": "443"}[scheme]
	pair := []string{scheme + ".proxy", "proxy"}
	for i, prefix := range pair {
		if host := p[prefix+"Host"]; host.value != "" {
			port := firstPort(p[prefix+"Port"].value, p[pair[1-i]+"Port"].value, usual)
			return &proxy.OwnProxy{Value: "http://" + hostAndPort(host.value, port), Setting: host.setting, File: host.file}
		}
	}
	if host := p["socksProxyHost"]; host.value != "" {
		return &proxy.OwnProxy{Value: "socks://" + hostAndPort(host.value, firstPort(p["socksProxyPort"].value, "1080")),
			Setting: host.setting, File: host.file}
	}
	return nil
}

// hostAndPort joins the two, with the brackets an IPv6 address needs whether or
// not it was given in them.
func hostAndPort(host, port string) string {
	if host = strings.Trim(host, "[]"); strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}

// firstPort is the first of these that names a port. Java takes one it cannot
// read as a number, and zero, as not given.
func firstPort(ports ...string) string {
	for _, port := range ports {
		if port != "" && strings.Trim(port, "0123456789") == "" && strings.Trim(port, "0") != "" {
			return port
		}
	}
	return ""
}

// exceptions is the list of addresses Java leaves out of the proxy its
// properties name. One that is set adds to the usual one, and one set to
// nothing takes that away too.
func (p properties) exceptions() *proxy.OwnExceptions {
	set, given := p[nonProxyHosts]
	switch {
	case !given:
		return &proxy.OwnExceptions{List: alwaysWithoutOnes, Setting: nonProxyHosts}
	case set.value == "":
		return nil
	}
	return &proxy.OwnExceptions{List: set.value + "|" + alwaysWithoutOnes, Setting: set.setting, File: set.file}
}
