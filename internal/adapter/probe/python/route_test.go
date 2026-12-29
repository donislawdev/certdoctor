package python

import (
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

const (
	corp  = "http://corp.example:8080"
	other = "http://other.example:3128"
)

func section(name, value string) string { return "[" + name + "]\nproxy = " + value + "\n" }

// pipCase is the files of one machine by their paths, its variables, and the
// proxy pip takes with the place it stands in, or why that is not known.
type pipCase struct {
	name     string
	files    map[string]string
	vars     map[string]string
	value    string
	from     string
	why      string
	noPython bool
}

// pipOf is the row of pip on a machine whose pip belongs to the Python in the
// directory beside it.
func pipOf(t *testing.T, platform string, c pipCase) proxy.Program {
	t.Helper()
	w := newWorld(platform)
	bin, pip, line := abs("/usr/bin"), "pip3", "#!"+abs("/usr/bin/python3")+"\n"
	if platform == "windows" {
		bin, pip = abs("/Python313/Scripts"), "pip.exe"
		line = launcher(t, "#!"+filepath.Join(abs("/Python313"), "python.exe")+"\n")
		w.disk.put(filepath.Join(abs("/Python313"), "python.exe"), "MZ")
	} else if !c.noPython {
		w.disk.put(filepath.Join(bin, "python3"), "ELF")
	}
	w.disk.put(filepath.Join(bin, pip), line)
	for path, text := range c.files {
		w.disk.put(path, text)
	}
	lookup := func(name string) (string, bool) {
		value, set := c.vars[name]
		return value, set
	}
	for _, p := range Programs(w.disk.source, w.disk.resolve, w.alias, []string{bin}, Machine{Platform: platform, Lookup: lookup}) {
		if p.Name == "pip" {
			return p
		}
	}
	t.Fatal("no row for pip")
	return proxy.Program{}
}

// The files pip reads on the Linux machine of these tests, each overruled by the
// next. The Python is at a path that is whole on the system the test runs on.
const (
	machineConf = "/etc/pip.conf"
	olderConf   = "/home/jdoe/.pip/pip.conf"
	accountConf = "/home/jdoe/.config/pip/pip.conf"
	chosenConf  = "/etc/chosen.conf"
)

var besideConf = abs("/usr/pip.conf")

// atHome is the variables of an account with a home directory, and these.
func atHome(pairs ...string) map[string]string {
	vars := map[string]string{"HOME": "/home/jdoe", "USERPROFILE": "/Users/jdoe"}
	for i := 0; i < len(pairs); i += 2 {
		vars[pairs[i]] = pairs[i+1]
	}
	return vars
}

var pipCases = map[string][]pipCase{
	"linux": {
		{name: "nothing", vars: atHome()},
		{name: "a file for every account", vars: atHome(), files: map[string]string{machineConf: section("global", corp)}, value: corp, from: machineConf},
		{name: "the older place over it", vars: atHome(), files: map[string]string{machineConf: section("global", other), olderConf: section("global", corp)},
			value: corp, from: olderConf},
		{name: "the account's place over that", vars: atHome(), files: map[string]string{olderConf: section("global", other), accountConf: section("global", corp)},
			value: corp, from: accountConf},
		{name: "the file beside its Python over that", vars: atHome(),
			files: map[string]string{accountConf: section("global", other), besideConf: section("global", corp)}, value: corp, from: besideConf},
		{name: "the file a variable names over that", vars: atHome("PIP_CONFIG_FILE", chosenConf),
			files: map[string]string{besideConf: section("global", other), chosenConf: section("global", corp)}, value: corp, from: chosenConf},
		{name: "and in place of the account's", vars: atHome("PIP_CONFIG_FILE", chosenConf),
			files: map[string]string{accountConf: section("global", other), chosenConf: "[global]\ntimeout = 5\n"}},
		{name: "the variable for the proxy over them all", vars: atHome("PIP_PROXY", corp),
			files: map[string]string{besideConf: section("global", other)}, value: corp, from: "PIP_PROXY"},
		{name: "the section of the command, wherever it stands", vars: atHome(),
			files: map[string]string{machineConf: section("install", corp), besideConf: section("global", other)}, value: corp, from: machineConf},
		{name: "a later file that empties it", vars: atHome(), files: map[string]string{accountConf: section("global", corp), besideConf: section("global", "")}},
		{name: "with the dashes of the command line", vars: atHome(), files: map[string]string{accountConf: "[global]\n--Proxy = " + corp + "\n"},
			value: corp, from: accountConf},
		{name: "a directory of its own for settings", vars: atHome("XDG_CONFIG_HOME", "/conf", "XDG_CONFIG_DIRS", "/everyone"),
			files: map[string]string{"/conf/pip/pip.conf": section("global", corp), accountConf: section("global", other)},
			value: corp, from: "/conf/pip/pip.conf"},
		{name: "no settings at all, as the person asked", vars: atHome("PIP_CONFIG_FILE", "/dev/null"),
			files: map[string]string{accountConf: section("global", corp)}},
		{name: "a file found by where pip is started", vars: atHome("PIP_CONFIG_FILE", "chosen.conf"),
			files: map[string]string{accountConf: section("global", corp)}, why: `PIP_CONFIG_FILE is "chosen.conf", which depends on the directory`},
		{name: "a file of another shape", vars: atHome(), files: map[string]string{accountConf: "proxy = " + corp + "\n"}, why: "line 1"},
		{name: "a virtual environment's own", vars: atHome(), files: map[string]string{abs("/usr/pyvenv.cfg"): "home = /opt\n", besideConf: section("global", corp)},
			value: corp, from: besideConf},
		{name: "a pip whose Python is gone", vars: atHome(), noPython: true, why: "which Python this pip belongs to is not known"},
		{name: "and one whose settings name a proxy all the same", vars: atHome(), noPython: true,
			files: map[string]string{accountConf: section("global", corp)}, value: corp, from: accountConf},
		{name: "no home directory", vars: nil},
	},
	"windows": {
		{name: "a file for every account", vars: map[string]string{"ProgramData": "/ProgramData"},
			files: map[string]string{"/ProgramData/pip/pip.ini": section("global", corp)}, value: corp, from: "/ProgramData/pip/pip.ini"},
		{name: "the account's place over the older one", vars: atHome("APPDATA", "/Users/jdoe/AppData/Roaming"),
			files: map[string]string{"/Users/jdoe/pip/pip.ini": section("global", other), "/Users/jdoe/AppData/Roaming/pip/pip.ini": section("global", corp)},
			value: corp, from: "/Users/jdoe/AppData/Roaming/pip/pip.ini"},
		{name: "the file beside its Python", vars: atHome(),
			files: map[string]string{abs("/Python313/pip.ini"): section("global", corp)}, value: corp, from: abs("/Python313/pip.ini")},
	},
	"darwin": {
		{name: "a file for every account", vars: atHome(), files: map[string]string{"/Library/Application Support/pip/pip.conf": section("global", corp)},
			value: corp, from: "/Library/Application Support/pip/pip.conf"},
		{name: "the account's place on this system over the others", vars: atHome(),
			files: map[string]string{olderConf: section("global", other), accountConf: section("global", other),
				"/home/jdoe/Library/Application Support/pip/pip.conf": section("global", corp)},
			value: corp, from: "/home/jdoe/Library/Application Support/pip/pip.conf"},
	},
}

// WHERE pip LOOKS FOR ITS SETTINGS AND WHICH OF THEM WINS - ADR191, by the code
// of pip 26.2.1. The canary is in the table: each file is overruled by the one
// after it, so an order read backwards fails here.
func TestPipIsToldItsProxyByTheLastFileThatNamesOne(t *testing.T) {
	for platform, cases := range pipCases {
		for _, c := range cases {
			var want *proxy.OwnProxy
			switch {
			case c.from == "PIP_PROXY":
				want = &proxy.OwnProxy{Value: c.value, Setting: c.from}
			case c.from != "":
				want = &proxy.OwnProxy{Value: c.value, Setting: "proxy", File: filepath.Clean(c.from)}
			}
			got := pipOf(t, platform, c)
			if got.Own != nil {
				got.Own.File = strings.ReplaceAll(got.Own.File, "/", string(filepath.Separator))
			}
			if !reflect.DeepEqual(got.Own, want) || (got.Unread == "") != (c.why == "") || !strings.Contains(got.Unread, c.why) ||
				got.Habit != proxy.HabitRequests {
				t.Errorf("%s, %s: got %+v %q, want %+v %q", platform, c.name, got.Own, got.Unread, want, c.why)
			}
		}
	}
}

// A SETTINGS FILE THAT IS THERE AND CANNOT BE READ leaves the row open.
func TestASettingsFilePipReadsAndThisProgramCannotIsSaid(t *testing.T) {
	r := pipReading{home: "/home/jdoe", on: Machine{Platform: "linux", Lookup: func(string) (string, bool) { return "", false }},
		source: func(string) (io.ReadCloser, error) { return nil, errors.New("it is on another host") }}
	if own, why := r.proxy(abs("/usr")); own != nil || !strings.Contains(why, "could not be read by this program (it is on another host)") {
		t.Errorf("got %+v %q", own, why)
	}
}

// PYTHON HAS NO PROXY SETTING OF ITS OWN, and the stand-in that opens the Store is
// no Python and no pip.
func TestTheRowsAreForThePythonACommandStarts(t *testing.T) {
	w := newWorld("windows")
	apps, installed := abs("/Users/jdoe/AppData/Local/Microsoft/WindowsApps"), abs("/Python313")
	w.aliases[filepath.Join(apps, "python.exe")] = storeStandIn
	on := Machine{Platform: "windows", Lookup: func(string) (string, bool) { return "", false }}
	if got := Programs(w.disk.source, w.disk.resolve, w.alias, []string{apps}, on); got != nil {
		t.Errorf("the stand-in alone has %+v", got)
	}
	w.disk.put(filepath.Join(installed, "python.exe"), "MZ")
	want := []proxy.Program{{Name: "python", Path: filepath.Join(installed, "python.exe"), Habit: proxy.HabitPython}}
	if got := Programs(w.disk.source, w.disk.resolve, w.alias, []string{apps, installed}, on); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// A pip that is an alias belongs to a Python inside a package.
	w.aliases[filepath.Join(apps, "pip.exe")] = "PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0"
	got := Programs(w.disk.source, w.disk.resolve, w.alias, []string{apps, installed}, on)
	if len(got) != 2 || got[1].Own != nil || !strings.HasPrefix(got[1].Unread, "which Python this pip belongs to is not known") {
		t.Errorf("an alias of pip: %+v", got)
	}
}

// FuzzTheProxyPipIsToldIsInItsFile reads a pip.conf.
//
// What it holds: the proxy a row names stands in the file, and a file that is not
// read is named by its lines and never quoted, because it may hold a password.
func FuzzTheProxyPipIsToldIsInItsFile(f *testing.F) {
	for _, seed := range []string{
		section("global", corp), section("install", corp) + section("global", ""), "[global]\nproxy = a\n  b\n", "[global]\n--proxy: x\nproxy = y\n",
		"[DEFAULT]\nproxy = x\n[global]\n", "proxy = x\n", "[global\n", "\xff", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		d := newDisk()
		d.put(machineConf, text)
		r := pipReading{source: d.source, on: Machine{Platform: "linux", Lookup: func(string) (string, bool) { return "", false }}}
		own, why := r.proxy(abs("/usr"))
		if own != nil && (why != "" || own.Value == "") {
			t.Fatalf("%q gave %+v and %q", text, own, why)
		}
		if own != nil && !strings.Contains(own.Value, "\n") && !strings.Contains(text, own.Value) {
			t.Fatalf("%q gave the proxy %q", text, own.Value)
		}
		if read, refused := probe.ReadINI("pip.conf", text); refused == "" && own == nil {
			for _, name := range []string{"global", "install"} {
				if value, _ := read.Value(name, "proxy"); value != "" && name == "install" {
					t.Fatalf("%q names %q for this command and the row says nothing", text, value)
				}
			}
		}
		if len(text) > 40 && strings.Contains(why, text) {
			t.Fatalf("the whole file came out in %q", why)
		}
	})
}
