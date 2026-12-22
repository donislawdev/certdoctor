package node

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
)

// The files the cases below name, on the Linux machine of npm_test.go.
var (
	globalrc  = p("/usr/local/etc/npmrc")
	corpPEM   = p("/etc/ssl/corp.pem")
	otherPEM  = p("/etc/ssl/other.pem")
	emptyPEM  = p("/etc/ssl/empty.pem")
	builtinrc = filepath.Join(unixNpmDir, "npmrc")
)

// settingsCase is one machine and what npm 12.2.3 makes of its configuration:
// the key of npm's own list and the file a person opens to change it, both
// empty when npm uses its node's list, whether the check is off, and the words
// of a reading this program refuses.
type settingsCase struct {
	name   string
	files  map[string]string
	errs   map[string]error
	vars   []string
	key    string
	place  string
	chosen string
	off    bool
	says   string
}

// settingsCases follow flatten in config/lib/definitions/index.js of npm
// 12.2.3, each measured with probe S43 where it says so.
var settingsCases = []settingsCase{
	{name: "nothing set"},
	{name: "a cafile in the user's file", files: map[string]string{unixUserrc: "cafile=/etc/ssl/corp.pem"},
		key: "cafile", place: corpPEM, chosen: "cafile"},
	{name: "ca=null in the user's file over a global cafile (S43)",
		files: map[string]string{globalrc: "cafile=/etc/ssl/corp.pem", unixUserrc: "ca=null"}},
	{name: "ca after cafile in one file wins (S43)",
		files: map[string]string{unixUserrc: "cafile=/etc/ssl/corp.pem\nca=x"}, key: "ca", place: unixUserrc},
	{name: "cafile after ca in one file wins",
		files: map[string]string{unixUserrc: "ca=x\ncafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM},
	{name: "a variable beats the user's file", files: map[string]string{unixUserrc: "cafile=/etc/ssl/other.pem"},
		vars: []string{"npm_config_cafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM,
		chosen: "npm_config_cafile"},
	{name: "a cafile that is not there keeps the list before it",
		files: map[string]string{unixUserrc: "ca=x\ncafile=/etc/ssl/missing.pem"}, key: "ca", place: unixUserrc},
	{name: "an empty cafile keeps it", files: map[string]string{unixUserrc: "ca=x\ncafile=/etc/ssl/empty.pem"},
		key: "ca", place: unixUserrc},
	{name: "cafile=false keeps it", files: map[string]string{unixUserrc: "ca=x\ncafile=false"}, key: "ca",
		place: unixUserrc},
	{name: "cafile='0' keeps it", files: map[string]string{unixUserrc: "ca=x\ncafile='0'"}, key: "ca",
		place: unixUserrc},
	{name: "a cafile under ~", files: map[string]string{unixUserrc: "cafile=~/certs/corp.pem",
		p("/home/jdoe/certs/corp.pem"): "pem"}, key: "cafile", place: p("/home/jdoe/certs/corp.pem")},
	{name: "cafile=true stops npm", files: map[string]string{unixUserrc: "cafile=true"}, says: "is not a path"},
	{name: "a cafile list stops npm", files: map[string]string{unixUserrc: "cafile[]=/etc/ssl/corp.pem"},
		says: "is not a path"},
	{name: "a relative cafile", files: map[string]string{unixUserrc: "cafile=corp.pem"},
		says: "resolves against the directory"},
	{name: "a cafile this program may not read", files: map[string]string{unixUserrc: "cafile=/etc/ssl/corp.pem"},
		errs: map[string]error{corpPEM: errors.New("blocked")}, says: "could not be read by this program"},
	{name: "ca in a variable", vars: []string{"npm_config_ca=x"}, says: "carries npm's list itself"},
	{name: "ca=true", files: map[string]string{unixUserrc: "ca=true"}, says: "is not text"},
	{name: "ca as a JSON object", files: map[string]string{unixUserrc: `ca='{"a":1}'`}, says: "is not text"},
	{name: "a ca entry that is not text", files: map[string]string{unixUserrc: "ca[]=true"},
		says: "holds an entry that is not text"},
	{name: "ca naming ${NAME?}", files: map[string]string{unixUserrc: "ca=${X?}"}, says: "names a variable as"},
	{name: "a cafile naming ${NAME?}", files: map[string]string{unixUserrc: "cafile=${X?}"},
		says: "names a variable as"},
	{name: "a key naming ${NAME?}", files: map[string]string{unixUserrc: "${X?}=1"}, says: "the key ${X?}"},
	{name: "globalconfig in the user's file",
		files: map[string]string{unixUserrc: "globalconfig=/etc/npmrc-corp", globalrc: "strict-ssl=false",
			p("/etc/npmrc-corp"): "cafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM},
	{name: "globalconfig in npm's own npmrc, as Alpine and Debian ship it",
		files: map[string]string{builtinrc: "globalconfig=/etc/npmrc\nprefix=/usr/local",
			p("/etc/npmrc"): "cafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM},
	{name: "globalconfig=true", files: map[string]string{unixUserrc: "globalconfig=true"},
		says: "globalconfig in " + unixUserrc + " is not a path"},
	{name: "userconfig from a variable", vars: []string{"npm_config_userconfig=/etc/npmrc-user"},
		files: map[string]string{p("/etc/npmrc-user"): "cafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM},
	{name: "PREFIX moves the global file", vars: []string{"PREFIX=/opt/npm"},
		files: map[string]string{p("/opt/npm/etc/npmrc"): "cafile=/etc/ssl/corp.pem"}, key: "cafile", place: corpPEM},
	{name: "DESTDIR puts the prefix under itself", vars: []string{"DESTDIR=/stage"},
		files: map[string]string{p("/stage/usr/local/etc/npmrc"): "cafile=/etc/ssl/corp.pem"}, key: "cafile",
		place: corpPEM},
	{name: "strict-ssl=false in the global file", files: map[string]string{globalrc: "strict-ssl=false"}, off: true},
	{name: "strict-ssl=yes", files: map[string]string{unixUserrc: "strict-ssl=yes"}, says: "neither true nor false"},
	{name: "the last of two variables for one key",
		vars: []string{"npm_config_strict_ssl=false", "NPM_CONFIG_STRICT_SSL=true"}},
	{name: "variables npm does not read", vars: []string{"npm_config_ca=", "npm_config_=x", "JUSTNAME",
		"npm_config_//registry.example.com/:always-auth=true", "npm_config_registry=https://example.com/"}},
	{name: "a user file this program may not open is npm's empty one",
		files: map[string]string{unixUserrc: "strict-ssl=false"}, errs: map[string]error{unixUserrc: fs.ErrPermission}},
	{name: "a user file that is a directory is an empty one", errs: map[string]error{
		unixUserrc: &file.NotRegular{Path: unixUserrc, Mode: fs.ModeDir}}},
}

// THE SETTINGS ARE npm's FLATTENING of every place it reads, lowest first - and
// a reading this program cannot be sure of is said rather than guessed.
func TestTheSettingsAreNpmsFlattening(t *testing.T) {
	for _, c := range settingsCases {
		t.Run(c.name, func(t *testing.T) {
			m := withFiles(unixMachine(), map[string]string{corpPEM: "pem", otherPEM: "pem", emptyPEM: ""})
			m = withFiles(m, c.files)
			m.errs = c.errs
			reading := newConfigReading(m.ports(), unixEnv(c.vars...))
			s, why := npmLayersThenSettings(reading)
			if c.says != "" {
				if !strings.Contains(why, c.says) {
					t.Fatalf("got %q, want it to say %q", why, c.says)
				}
				return
			}
			if why != "" {
				t.Fatalf("refused with %q", why)
			}
			if (s.off != nil) != c.off {
				t.Errorf("the check is off: %+v, want %v", s.off, c.off)
			}
			key, place, chosen := "", "", ""
			if s.list != nil {
				key, place, chosen = s.list.key, s.list.place(), s.list.selector()
			}
			if key != c.key || place != c.place || c.chosen != "" && chosen != c.chosen {
				t.Errorf("npm's own list is %q in %q chosen by %q, want %q in %q chosen by %q", key, place, chosen,
					c.key, c.place, c.chosen)
			}
		})
	}
}

func npmLayersThenSettings(reading configReading) (trustSettings, string) {
	layers, why := reading.npmLayers(unixNpmDir, unixNode)
	if why != "" {
		return trustSettings{}, why
	}
	return reading.settingsOf(layers)
}

// EVERY ENTRY OF A ca LIST IS READ, each on its own - a list with two roots
// holds both.
func TestEveryEntryOfACaListIsRead(t *testing.T) {
	b := newBench(t)
	userrc := "ca[]=" + jsonOf(t, pemOf(b.root)) + "\nca[]=" + jsonOf(t, pemOf(b.other)) + "\n"
	m := withFiles(unixMachine(), map[string]string{unixUserrc: userrc})
	s, why := npmLayersThenSettings(newConfigReading(m.ports(), unixEnv()))
	if why != "" || s.list == nil || string(s.list.pem) != pemOf(b.root)+pemOf(b.other) {
		t.Errorf("read %+v (%q), want both roots", s.list, why)
	}
}

// pathCase is one path as npm's parseField reads it.
type pathCase struct {
	platform, home, raw string
	want, says          string
}

func TestPathOfIsParseFieldForAPath(t *testing.T) {
	cases := []pathCase{
		{"linux", "/home/jdoe", "~/certs/corp.pem", filepath.Join("/home/jdoe", "certs/corp.pem"), ""},
		{"linux", "/home/jdoe", "  /etc/ssl/corp.pem  ", filepath.Clean("/etc/ssl/corp.pem"), ""},
		{"windows", `C:\Users\jdoe`, `~\certs\corp.pem`, filepath.Join(`C:\Users\jdoe`, `certs\corp.pem`), ""},
		{"windows", `C:\Users\jdoe`, `C:\certs\corp.pem`, filepath.Clean(`C:\certs\corp.pem`), ""},
		{"windows", `C:\Users\jdoe`, `\\server\share\corp.pem`, filepath.Clean(`\\server\share\corp.pem`), ""},
		{"windows", `C:\Users\jdoe`, "//server/share/corp.pem", filepath.Clean("//server/share/corp.pem"), ""},
		{"linux", "/home/jdoe", "~\\corp.pem", "", "resolves against the directory"},
		{"windows", `C:\Users\jdoe`, `\certs\corp.pem`, "", "resolves against the directory"},
		{"linux", "/home/jdoe", "corp.pem", "", "resolves against the directory"},
		{"linux", "", "~/corp.pem", "", "is not known here"},
		{"linux", "/home/jdoe", "~//etc/corp.pem", "", "does not follow"},
		{"windows", `C:\Users\jdoe`, `~/C:\corp.pem`, "", "does not follow"},
		{"linux", "/home/jdoe", "${X?}/corp.pem", "", "names a variable as"},
	}
	for _, c := range cases {
		r := configReading{platform: c.platform, home: c.home, lookup: variablesLookup(nil, c.platform)}
		got, why := r.pathOf("cafile", c.raw)
		if got != c.want || !strings.Contains(why, c.says) || c.says == "" && why != "" {
			t.Errorf("%s %q gave %q (%q), want %q (%q)", c.platform, c.raw, got, why, c.want, c.says)
		}
	}
}

// A VARIABLE'S NAME KEEPS NO CASE ON WINDOWS, and Windows keeps names that
// begin with "=".
func TestTheVariablesAreReadAsAProcessSeesThem(t *testing.T) {
	variables := []string{"=C:=C:\\work", "Home=/home/jdoe", "HOME=/home/bob", "JUSTNAME"}
	if v, set := variablesLookup(variables, "linux")("HOME"); !set || v != "/home/bob" {
		t.Errorf("Linux read HOME as %q", v)
	}
	if v, set := variablesLookup(variables, "windows")("HOME"); !set || v != "/home/jdoe" {
		t.Errorf("Windows read HOME as %q, want the first of any case", v)
	}
	if v, set := variablesLookup(variables, "windows")("=C:"); !set || v != "C:\\work" {
		t.Errorf("Windows read =C: as %q", v)
	}
	if _, set := variablesLookup(variables, "linux")("JUSTNAME"); set {
		t.Error("a variable without = was read")
	}
	if _, _, ok := splitVariable(""); ok {
		t.Error("an empty variable was split")
	}
}

// ~ IS HOME, else USERPROFILE on Windows, and nothing that names no one place.
func TestHomeIsWhatNodeReadsAsTheHomeDirectory(t *testing.T) {
	cases := []struct {
		platform  string
		variables []string
		want      string
	}{
		{"linux", []string{"HOME=/home/jdoe"}, "/home/jdoe"},
		{"linux", []string{"USERPROFILE=/home/jdoe"}, ""},
		{"windows", []string{"USERPROFILE=C:/Users/jdoe"}, "C:/Users/jdoe"},
		{"windows", []string{"HOME=C:/home", "USERPROFILE=C:/Users/jdoe"}, "C:/home"},
		{"linux", []string{"HOME=home"}, ""},
	}
	for _, c := range cases {
		if got := homeOf(variablesLookup(c.variables, c.platform), c.platform); got != c.want {
			t.Errorf("%s %v gave %q, want %q", c.platform, c.variables, got, c.want)
		}
	}
}

// A VALUE NAMES WHERE IT CAME FROM - the variable before the file, since a
// variable is what npm read last - and falsy is JavaScript's false for what ini
// and JSON give.
func TestTheSmallRulesAreJavaScripts(t *testing.T) {
	for from, want := range map[origin]string{
		{}:                                   "npm's defaults",
		{file: globalrc}:                     globalrc,
		{variable: "npm_config_cafile"}:      "npm_config_cafile",
		{file: globalrc, variable: "npm_ca"}: "npm_ca",
	} {
		if got := from.where(); got != want {
			t.Errorf("%+v is named %q, want %q", from, got, want)
		}
	}
	for value, want := range map[any]bool{nil: true, false: true, true: false, 0.0: true, 1.0: false} {
		if falsy(value) != want {
			t.Errorf("falsy(%#v) is %v", value, !want)
		}
	}
}
