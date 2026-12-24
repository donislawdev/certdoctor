//go:build windows

package main

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// ofTheLogon are the names Windows gives a value of its own after it has read
// the registry (probe S50): the machine's key names the system account as the
// user, and the temporary folder is given in its short form.
var ofTheLogon = map[string]bool{"USERNAME": true, "TEMP": true, "TMP": true}

// TestTheAccountsVariablesAreWhatWindowsGivesANewProgram reads this machine's
// variables both ways: as the window does, and as Windows puts them together
// for a program it starts. Two that differed would make a change out of
// nothing, or hide one.
//
// The search path is compared as a set of folders, because Windows leaves out
// some it holds twice. A value Windows leaves with a name in it is not compared:
// the variables of the logon are not there yet when it writes the machine's out.
func TestTheAccountsVariablesAreWhatWindowsGivesANewProgram(t *testing.T) {
	block, err := windows.GetCurrentProcessToken().Environ(false)
	if err != nil {
		t.Fatal(err)
	}
	given := variablesOf(block)
	read, err := accountVariables()
	if err != nil {
		t.Fatal(err)
	}
	if _, there := read[searchPath]; !there || len(read) < 5 {
		t.Fatalf("%d variables read, and Path among them is %v - too few to have proved anything", len(read), there)
	}
	set := func(path string) []string { return slices.Compact(slices.Sorted(slices.Values(folders(path)))) }
	for key, v := range read {
		theirs := given[key].value
		switch {
		case ofTheLogon[key], strings.Contains(theirs, "%"):
			// not what the registry holds
		case key == searchPath:
			if !slices.Equal(set(v.value), set(theirs)) {
				t.Errorf("Path was read as %d folders and Windows gives a new program %d", len(set(v.value)), len(set(theirs)))
			}
		case !read.agree(given, key):
			t.Errorf("%s was read as %d characters and Windows gives a new program %d", v.name, len(v.value), len(theirs))
		}
	}
}

// TestTheAccountGoesBeforeTheMachine puts the two lists together by the three
// rules, each the way Windows Server 2025 answered it in probe S50.
func TestTheAccountGoesBeforeTheMachine(t *testing.T) {
	const system, tools = `C:\Windows\system32`, `C:\Tools`
	got := together(
		[]kept{{"Path", `%SystemRoot%\system32;`, true}, {"BOTH", "machine", false}, {"OS", "Windows_NT", false},
			{"TAKEN_AWAY", "machine", false}, {"EMPTY", "", false}},
		[]kept{{"PATH", tools, false}, {"NAMES_ANOTHER", `%both%\100%`, true}, {"Both", "account", false},
			{"TAKEN_AWAY", "", false}, {"EMPTY", "account", false}, {"PLAIN", "%SystemRoot%", false}, {"UNKNOWN", "%NOT_THERE%", true}},
		variablesOf([]string{`SystemRoot=C:\Windows`}))
	want := map[string]string{
		"PATH": system + ";" + tools, "BOTH": "account", "OS": "Windows_NT", "EMPTY": "account",
		"NAMES_ANOTHER": `account\100%`, "PLAIN": "%SystemRoot%", "UNKNOWN": "%NOT_THERE%",
	}
	for key, value := range want {
		if got[key].value != value {
			t.Errorf("%s is %q, want %q", key, got[key].value, value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d variables, want %d: %v", len(got), len(want), got)
	}
	for label, lists := range map[string][2][]kept{
		"a Path only the account has":  {nil, {{"Path", tools, false}}},
		"an empty Path of the account": {{{"Path", tools, false}}, {{"Path", "", false}}},
	} {
		if alone := together(lists[0], lists[1], nil); !slices.Equal(folders(alone[searchPath].value), []string{tools}) {
			t.Errorf("%s is %q", label, alone[searchPath].value)
		}
	}
	if nameable("") || nameable("A=B") || !nameable("ProgramFiles(x86)") {
		t.Error("the names a program can be given are told apart wrongly")
	}
}
