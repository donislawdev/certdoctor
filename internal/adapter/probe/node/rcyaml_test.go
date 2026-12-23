package node

import "testing"

// ONE LINE OF A .yarnrc IS TWO WORDS OR IT IS NOT READ - lockfile/parse.js.
func TestYarnrcPairReadsAKeyAndAValue(t *testing.T) {
	for line, want := range map[string]any{
		"cafile a.pem":     "a.pem",
		`cafile "a b"`:     "a b",
		`"cafile": "a"`:    "a",
		"cafile true":      true,
		"cafile false # x": false,
		"cafile 0":         0.0,
		"cafile 8080":      8080.0,
	} {
		key, value, ok := yarnrcPair(line)
		if !ok || key != "cafile" || value != want {
			t.Errorf("%q read as %q %v (%v), want %v", line, key, value, ok, want)
		}
	}
	for _, line := range []string{"cafile", "  cafile a", "cafile a b", "cafile trueish", "cafile 80x", "cafile _a",
		`cafile "a\qb"`, `"a\qb" c`, "true a", "cafile:"} {
		if key, value, ok := yarnrcPair(line); ok {
			t.Errorf("%q read as %q %v, want nothing", line, key, value)
		}
	}
}

// A YARN_ VARIABLE NAMES A SETTING IN CAMEL CASE.
func TestCamelIsTheSettingAVariableNames(t *testing.T) {
	for rest, want := range map[string]string{"HTTPS_CA_FILE_PATH": "httpsCaFilePath", "ignore_path": "ignorePath",
		"CAFILE": "cafile", "A__B": "aB"} {
		if got := camel(rest); got != want {
			t.Errorf("%s is %q, want %q", rest, got, want)
		}
	}
}
