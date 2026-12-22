package node

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// readingOn is the reading of a program with these variables and no files.
func readingOn(platform string, variables ...string) configReading {
	return newConfigReading(npmMachine{}.ports(), Environment{Platform: platform, Variables: variables}).as("pnpm")
}

// ${NAME} IS FILLED AS THE PROGRAMS THAT AGREE FILL IT, and a form they read
// differently is a sentence. yarn 1 takes everything in the braces for a name.
func TestFilledPutsVariablesIn(t *testing.T) {
	r := readingOn("linux", "CORP=/etc/ssl", "EMPTY=")
	classic := r
	classic.wholeNames = true
	cases := []struct {
		reading   configReading
		text, out string
		unset     bool
		odd       bool
	}{
		{r, "plain", "plain", false, false},
		{r, "${CORP}/a and ${CORP}/b", "/etc/ssl/a and /etc/ssl/b", false, false},
		{r, "${NONE}/a", "/a", true, false},
		{r, "${EMPTY}/a", "/a", false, false},
		{r, "${NONE-x}/a", "x/a", false, false},
		{r, "${EMPTY-x}/a", "/a", false, false},
		{r, "${EMPTY:-x}/a", "x/a", false, false},
		{r, "${CORP:-x}/a", "/etc/ssl/a", false, false},
		{classic, "${CORP:-x}/a", "/a", true, false},
		{r, "${NONE", "", false, true},
		{r, "${NONE?}", "", false, true},
		{r, `\${CORP}`, "", false, true},
		{r, "${A${CORP}}", "", false, true},
	}
	for _, c := range cases {
		out, unset, why := c.reading.filled(c.text)
		if out != c.out || unset != c.unset || strings.Contains(why, "writes a variable in a form") != c.odd {
			t.Errorf("%q filled as %q (unset %v, %q), want %q (unset %v, odd %v)", c.text, out, unset, why, c.out, c.unset, c.odd)
		}
	}
}

// A PATH IN A FILE LEADS FROM THE DIRECTORY OF THAT FILE, and one Windows reads
// from a drive this program does not know is a sentence.
func TestUnderResolvesAgainstTheFilesOwnDirectory(t *testing.T) {
	windows := filepath.FromSlash("C:/conf")
	cases := []struct{ platform, dir, text, want string }{
		{"linux", p("/etc/conf"), "corp.pem", p("/etc/conf/corp.pem")},
		{"linux", p("/etc/conf"), "/etc/ssl/corp.pem", corpPEM},
		{"windows", windows, "corp.pem", filepath.Join(windows, "corp.pem")},
		{"windows", windows, "C:/certs/corp.pem", filepath.FromSlash("C:/certs/corp.pem")},
		{"windows", windows, "/corp.pem", ""},
		{"windows", windows, `\corp.pem`, ""},
		{"windows", windows, "C:corp.pem", ""},
	}
	for _, c := range cases {
		got, why := readingOn(c.platform).under(c.dir, "cafile", c.text)
		if got != c.want || (c.want == "") != strings.Contains(why, "a Windows path this program does not follow") {
			t.Errorf("%s %q leads to %q (%q), want %q", c.platform, c.text, got, why, c.want)
		}
	}
	// A cafile OF THAT KIND STOPS THE READING of the two that resolve it there.
	files := map[string]string{filepath.FromSlash("C:/Users/jdoe/.npmrc"): "cafile=/corp.pem"}
	reading := newConfigReading(npmMachine{files: files}.ports(), windowsEnv()).as("pnpm")
	if _, why := reading.pnpm11(probe.Target{}); !strings.Contains(why, "a Windows path") {
		t.Errorf("pnpm 11 says %q", why)
	}
	if _, why := reading.pnpm12(probe.Target{}); !strings.Contains(why, "a Windows path") {
		t.Errorf("pnpm 12 says %q", why)
	}
	files = map[string]string{filepath.FromSlash("C:/Users/jdoe/.yarnrc.yml"): "httpsCaFilePath: /corp.pem"}
	reading = newConfigReading(npmMachine{files: files}.ports(), windowsEnv()).as("yarn")
	if _, why := reading.yarnModern(); !strings.Contains(why, "a Windows path") {
		t.Errorf("yarn 4 says %q", why)
	}
}

// THE HOME DIRECTORY IS THE ONE node GIVES, NOT npm's - USERPROFILE alone on
// Windows, whatever HOME holds there.
func TestYarnAndPnpmReadTheHomeDirectoryOfNode(t *testing.T) {
	for _, c := range []struct {
		platform, want string
		variables      []string
	}{
		{"linux", "/home/jdoe", []string{"HOME=/home/jdoe"}},
		{"linux", "", []string{"HOME=jdoe"}},
		{"linux", "", nil},
		{"windows", "C:/Users/jdoe", []string{"HOME=/c/Users/bob", "USERPROFILE=C:/Users/jdoe"}},
		{"windows", "", []string{"HOME=C:/Users/bob"}},
	} {
		if got := readingOn(c.platform, c.variables...).home; got != c.want {
			t.Errorf("%s with %q is at home in %q, want %q", c.platform, c.variables, got, c.want)
		}
	}
}

// pnpm KEEPS FILES OF ITS OWN IN A PLACE EACH PLATFORM HAS - getConfigDir.
func TestPnpmsOwnDirectoryIsThePlatforms(t *testing.T) {
	for _, c := range []struct {
		platform, want, says string
		variables            []string
	}{
		{"linux", "/home/jdoe/.config/pnpm", "", []string{"HOME=/home/jdoe", "LOCALAPPDATA=/x"}},
		{"linux", "/etc/xdg/pnpm", "", []string{"HOME=/home/jdoe", "XDG_CONFIG_HOME=/etc/xdg"}},
		{"darwin", "/Users/jdoe/Library/Preferences/pnpm", "", []string{"HOME=/Users/jdoe"}},
		{"windows", "C:/Users/jdoe/AppData/Local/pnpm/config", "",
			[]string{"USERPROFILE=C:/Users/jdoe", "LOCALAPPDATA=C:/Users/jdoe/AppData/Local"}},
		{"windows", "C:/Users/jdoe/.config/pnpm", "", []string{"USERPROFILE=C:/Users/jdoe"}},
		{"linux", "", "the home directory pnpm reads its settings from", nil},
	} {
		got, why := readingOn(c.platform, c.variables...).pnpmDirectory()
		if got != p(c.want) || !strings.Contains(why, c.says) || c.says == "" && why != "" {
			t.Errorf("%s with %q keeps them in %q (%q), want %q (%q)", c.platform, c.variables, got, why, c.want, c.says)
		}
	}
}

// A LIST FOR ONE REGISTRY COUNTS WHEN THAT REGISTRY IS THE ONE ASKED ABOUT, the
// port https has anyway written or not.
func TestAListForOneRegistryIsMatchedByItsHost(t *testing.T) {
	for _, c := range []struct {
		key, url string
		want     bool
	}{
		{"//registry.test/:cafile", "https://registry.test/", true},
		{"//Registry.Test/npm/:ca", "https://registry.test:443/", true},
		{"//registry.test:443/:ca", "https://registry.test", true},
		{"//registry.test:8443/:ca", "https://registry.test/", false},
		{"//other.test/:cafile", "https://registry.test/", false},
		{"//registry.test/:_authToken", "https://registry.test/", false},
		{"cafile", "https://registry.test/", false},
		{"//registry.test/:ca", "https://registry.test:port/", false},
	} {
		if got := ofItsOwn(c.key, probe.Target{URL: c.url}); got != c.want {
			t.Errorf("%s for %s is %v, want %v", c.key, c.url, got, c.want)
		}
	}
}

// AN EMPTY VALUE IS NO LIST for the programs that hand ca to node as it stands,
// and an entry that is not text is a sentence.
func TestWrittenTakesTextAndListsOfIt(t *testing.T) {
	r := readingOn("linux")
	b := newBench(t)
	from := origin{file: userNpmrc}
	for _, value := range []any{nil, false, ""} {
		if list, why := r.written(configValue{key: "ca", value: value, from: from}); list != nil || why != "" {
			t.Errorf("%v gave a list %+v (%q)", value, list, why)
		}
	}
	for _, value := range []any{true, 5.0, []any{"x", true}, map[string]any{"a": "b"}} {
		if _, why := r.written(configValue{key: "ca", value: value, from: from}); !strings.Contains(why, "is not text") {
			t.Errorf("%v says %q", value, why)
		}
	}
	list, why := r.written(configValue{key: "ca", value: []any{pemOf(b.root), pemOf(b.other)}, from: from})
	if why != "" || list == nil || string(list.pem) != pemOf(b.root)+pemOf(b.other) {
		t.Errorf("two entries gave %+v (%q), want both", list, why)
	}
}
