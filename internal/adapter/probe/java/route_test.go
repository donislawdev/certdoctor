package java

import (
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// The java of these tests and the file of its installation.
var (
	jdk21     = hostSpelling(`C:\jdk-21`)
	jdk21Java = filepath.Join(jdk21, "bin", "java.exe")
	jdk21Net  = filepath.Join(jdk21, "conf", "net.properties")
	jdk8Net   = filepath.Join(jdk21, "lib", "net.properties")
	jre8Net   = filepath.Join(jdk21, "jre", "lib", "net.properties")
)

const usualExceptions = "localhost|127.*|[::1]|0.0.0.0|[::0]"

// javaCase is the file of an installation, the variables, and what the row is
// told: "setting = value", the exceptions, "follows", or the beginning of why it
// is not known after "? ".
type javaCase struct {
	name     string
	at       string
	file     string
	vars     map[string]string
	platform string
	http     bool
	want     string
}

func options(held string) map[string]string { return map[string]string{"JAVA_TOOL_OPTIONS": held} }

var javaCases = []javaCase{
	{name: "told nothing", file: "# java.net.useSystemProxies=true\n"},
	{name: "a proxy in the variable", vars: options("-Dhttps.proxyHost=corp.example -Dhttps.proxyPort=8080"),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:8080 except http.nonProxyHosts = " + usualExceptions},
	{name: "for http alone", vars: options("-Dhttp.proxyHost=corp.example")},
	{name: "and asked for over http", http: true, vars: options("-Dhttp.proxyHost=corp.example"),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:80 except http.nonProxyHosts = " + usualExceptions},
	{name: "with no port", vars: options("-Dhttps.proxyHost=corp.example -Dhttps.proxyPort=many"),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "for every kind of address", vars: options("-DproxyHost=::1 -DproxyPort=8080"),
		want: "JAVA_TOOL_OPTIONS = http://[::1]:8080 except http.nonProxyHosts = " + usualExceptions},
	{name: "a SOCKS one", vars: options("-DsocksProxyHost=corp.example"),
		want: "JAVA_TOOL_OPTIONS = socks://corp.example:1080 except http.nonProxyHosts = " + usualExceptions},
	{name: "in the file", file: "https.proxyHost = corp.example\nhttps.proxyPort : 8080\n",
		want: "https.proxyHost in conf = http://corp.example:8080 except http.nonProxyHosts = " + usualExceptions},
	{name: "in the file of a Java 8", at: jdk8Net, file: "https.proxyHost=corp.example\n",
		want: "https.proxyHost in lib = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "in the one below its JRE", at: jre8Net, file: "https.proxyHost=corp.example\n",
		want: "https.proxyHost in lib = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "the variable over the file", file: "https.proxyHost=other.example\n", vars: options("-Dhttps.proxyHost=corp.example"),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "the last of the variables", vars: map[string]string{"JAVA_TOOL_OPTIONS": "-Dhttps.proxyHost=other.example",
		"JDK_JAVA_OPTIONS": "-Dhttps.proxyHost=third.example", "_JAVA_OPTIONS": "-Dhttps.proxyHost=corp.example"},
		want: "_JAVA_OPTIONS = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "the launcher's variable, which Java 8 does not read", at: jdk8Net,
		vars: map[string]string{"JDK_JAVA_OPTIONS": "-Dhttps.proxyHost=corp.example"}},
	{name: "exceptions of its own", vars: options(`-Dhttps.proxyHost=corp.example "-Dhttp.nonProxyHosts=*.a.example|b.example"`),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:443 except JAVA_TOOL_OPTIONS = *.a.example|b.example|" + usualExceptions},
	{name: "no exceptions at all", vars: options("-Dhttps.proxyHost=corp.example -Dhttp.nonProxyHosts="),
		want: "JAVA_TOOL_OPTIONS = http://corp.example:443"},

	{name: "the settings of Windows", vars: options("-Djava.net.useSystemProxies=true"), want: "follows"},
	{name: "the settings of macOS, in capitals", platform: "darwin", vars: options("-Djava.net.useSystemProxies=TRUE"), want: "follows"},
	{name: "the settings of a Linux desktop", platform: "linux", vars: options("-Djava.net.useSystemProxies=true"),
		want: "? java.net.useSystemProxies is on, and the desktop settings"},
	{name: "switched off", file: "java.net.useSystemProxies=true\n", vars: options("-Djava.net.useSystemProxies=false")},

	{name: "a quote left open", vars: options(`"-Dhttps.proxyHost=corp.example`), want: "? JAVA_TOOL_OPTIONS holds a quote that is not closed"},
	{name: "a file of options", vars: options("@options.txt"), want: "? JAVA_TOOL_OPTIONS names a file with more options"},
	{name: "a file of options for the machine", vars: options("-XX:VMOptionsFile=x"), want: "? JAVA_TOOL_OPTIONS names a file with more options"},
	{name: "a line that goes on in the next one", file: "x = a\\\nhttps.proxyHost=corp.example\n"},
	{name: "a proxy written over two lines", file: "https.proxyHost=corp\\\n.example\n", want: "? "},
	{name: "a comment that ends in a backslash", file: "# more \\\nhttps.proxyHost=corp.example\n! note \\\n\n",
		want: "https.proxyHost in conf = http://corp.example:443 except http.nonProxyHosts = " + usualExceptions},
	{name: "a property with no value", file: "https.proxyHost\n"},
	{name: "no such file beside this java", at: filepath.Join(jdk21, "net.properties"),
		want: "? the installation this java belongs to was not found beside it"},
}

func toldJava(p proxy.Program) string {
	place := func(setting, file string) string {
		if file == "" {
			return setting
		}
		return setting + " in " + filepath.Base(filepath.Dir(file))
	}
	switch {
	case p.Unread != "":
		return "? " + p.Unread
	case p.Follows:
		return "follows"
	case p.Own == nil:
		return ""
	}
	said := place(p.Own.Setting, p.Own.File) + " = " + p.Own.Value
	if p.Exceptions != nil {
		said += " except " + place(p.Exceptions.Setting, p.Exceptions.File) + " = " + p.Exceptions.List
	}
	return said
}

// WHICH PROXY JAVA IS TOLD TO USE, by its options and the file of its
// installation - ADR191.
func TestJavaIsToldItsProxyByItsProperties(t *testing.T) {
	for _, c := range javaCases {
		at, platform, target := c.at, c.platform, "https://a.example/"
		if at == "" {
			at = jdk21Net
		}
		if platform == "" {
			platform = "windows"
		}
		if c.http {
			target = "http://a.example/"
		}
		source := withContent(sourceOf(jdk21Java), map[string]string{at: c.file + " "})
		lookup := func(name string) (string, bool) {
			value, set := c.vars[name]
			return value, set
		}
		got := Programs(source, noLinks, []string{filepath.Join(jdk21, "bin")}, platform, lookup, probe.Target{URL: target})
		if len(got) != 1 || got[0].Name != "java" || got[0].Path != jdk21Java || got[0].Habit != proxy.HabitJava {
			t.Fatalf("%s: %+v", c.name, got)
		}
		if said := toldJava(got[0]); said != c.want && (!strings.HasPrefix(c.want, "? ") || !strings.HasPrefix(said, c.want)) {
			t.Errorf("%s: told %q\nwant %q", c.name, said, c.want)
		}
	}
}

// A MACHINE WITHOUT java HAS NO ROW, and a file that opens and cannot be read
// to its end leaves the row open.
func TestAJavaWhoseFileCannotBeReadIsLeftOpen(t *testing.T) {
	none := func(string) (string, bool) { return "", false }
	if got := Programs(sourceOf(), noLinks, []string{jdk21}, "linux", none, probe.Target{}); got != nil {
		t.Errorf("no java: %+v", got)
	}
	stuck := func(path string) (io.ReadCloser, error) {
		if path == jdk21Net {
			return io.NopCloser(io.MultiReader(strings.NewReader("x"), iotest.ErrReader(errors.New("the disk went away")))), nil
		}
		return sourceOf(jdk21Java)(path)
	}
	got := Programs(stuck, noLinks, []string{filepath.Join(jdk21, "bin")}, "linux", none, probe.Target{})
	if len(got) != 1 || !strings.Contains(got[0].Unread, "could not be read by this program") {
		t.Errorf("a file that cannot be read: %+v", got)
	}
}

// FuzzOptionsInQuotesComeBackAsTheyWere takes a variable with Java's options
// apart.
//
// What it holds: words put in quotes come back as they were, and nothing a
// property names was not in the variable.
func FuzzOptionsInQuotesComeBackAsTheyWere(f *testing.F) {
	for _, seed := range []string{
		"-Da=b -Dhttps.proxyHost=x", `"-Da=b c" -D'x y'=z`, `"`, "@file", "-Dhttps.proxyHost", "  ", "\u00a0-DproxyHost=x\t-Dx", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, held string) {
		words, closed := optionWords(held)
		if closed {
			var quoted []string
			for _, word := range words {
				sign := `"`
				if strings.Contains(word, sign) {
					sign = "'"
				}
				if strings.Contains(word, sign) {
					return
				}
				quoted = append(quoted, sign+word+sign)
			}
			if again, ok := optionWords(strings.Join(quoted, " ")); !ok || !slices.Equal(again, words) {
				t.Fatalf("%q splits into %q, and those in quotes into %q", held, words, again)
			}
		}
		// A byte that is no letter becomes another one on the way, and no property
		// that decides has any.
		read := properties{}
		if why := read.fromOptions("JAVA_TOOL_OPTIONS", held); why == "" && utf8.ValidString(held) {
			for name, given := range read {
				bare := strings.NewReplacer(`"`, "", "'", "").Replace(held)
				if !strings.Contains(bare, strings.NewReplacer(`"`, "", "'", "").Replace(name)) ||
					!strings.Contains(bare, strings.NewReplacer(`"`, "", "'", "").Replace(given.value)) {
					t.Fatalf("%q gave %s = %q", held, name, given.value)
				}
			}
		}
	})
}

// FuzzTheFileOfAJavaIsReadOrRefused reads a net.properties.
//
// What it holds: only the properties that decide are kept, each with a value
// from its own line, and a refusal does not quote the file.
func FuzzTheFileOfAJavaIsReadOrRefused(f *testing.F) {
	for _, seed := range []string{
		"https.proxyHost=x\n", "https.proxyHost : x\r\n", "https.proxyHost\tx", "a\\\nhttps.proxyHost=x", "# c\\\nproxyHost=x\n", "=\n:\n", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		read := properties{}
		if why := read.fromFile("net.properties", text); why != "" {
			if len(text) > 60 && strings.Contains(why, text) {
				t.Fatalf("the whole file came out in %q", why)
			}
			return
		}
		for name, held := range read {
			if !asked(name) || !strings.Contains(text, name) || !strings.Contains(text, held.value) || strings.Contains(held.value, "\n") {
				t.Fatalf("%q gave %s = %q", text, name, held.value)
			}
		}
	})
}
