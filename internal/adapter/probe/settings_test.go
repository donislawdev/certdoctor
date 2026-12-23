package probe

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/iotest"
)

// A VARIABLE'S NAME KEEPS NO CASE ON WINDOWS, and Windows keeps names that
// begin with "=".
func TestTheVariablesAreReadAsAProcessSeesThem(t *testing.T) {
	variables := []string{"=C:=C:\\work", "Home=/home/jdoe", "HOME=/home/bob", "JUSTNAME"}
	if v, set := VariablesLookup(variables, "linux")("HOME"); !set || v != "/home/bob" {
		t.Errorf("Linux read HOME as %q", v)
	}
	if v, set := VariablesLookup(variables, "windows")("HOME"); !set || v != "/home/jdoe" {
		t.Errorf("Windows read HOME as %q, want the first of any case", v)
	}
	if v, set := VariablesLookup(variables, "windows")("=C:"); !set || v != "C:\\work" {
		t.Errorf("Windows read =C: as %q", v)
	}
	if _, set := VariablesLookup(variables, "linux")("JUSTNAME"); set {
		t.Error("a variable without = was read")
	}
	if _, _, ok := SplitVariable(""); ok {
		t.Error("an empty variable was split")
	}
}

// ONE PLACE IS A PATH NO DIRECTORY CHANGES, by the platform's own rules.
func TestAPathNamesOnePlaceByItsPlatform(t *testing.T) {
	for _, c := range []struct {
		platform, path string
		want           bool
	}{
		{"linux", "/etc/corp.pem", true}, {"darwin", "/etc/corp.pem", true}, {"linux", "corp.pem", false},
		{"linux", "~/corp.pem", false}, {"linux", "", false}, {"linux", `C:\corp.pem`, false},
		{"windows", `C:\corp.pem`, true}, {"windows", "C:/corp.pem", true}, {"windows", `\\server\share\corp.pem`, true},
		{"windows", "//server/share/corp.pem", true}, {"windows", `C:corp.pem`, false}, {"windows", `\corp.pem`, false},
		{"windows", "/corp.pem", false}, {"windows", "", false},
	} {
		if got := NamesOnePlace(c.path, c.platform); got != c.want {
			t.Errorf("%s: %q names one place: %v, want %v", c.platform, c.path, got, c.want)
		}
	}
}

// A FILE IS READ WHOLE OR NOT AT ALL - what came before a read that failed is
// handed on with the error.
func TestReadTextSaysWhenAFileCouldNotBeRead(t *testing.T) {
	gone := errors.New("the disk went away")
	open := func(path string) (io.ReadCloser, error) {
		switch path {
		case "whole":
			return io.NopCloser(strings.NewReader("a: b")), nil
		case "flaky":
			return io.NopCloser(io.MultiReader(strings.NewReader("a"), iotest.ErrReader(gone))), nil
		}
		return nil, fs.ErrNotExist
	}
	if text, err := ReadText(open, "whole"); text != "a: b" || err != nil {
		t.Errorf("a whole file came out as %q (%v)", text, err)
	}
	if _, err := ReadText(open, "flaky"); !errors.Is(err, gone) {
		t.Errorf("a read that failed came out as %v", err)
	}
	if _, err := ReadText(open, "absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is not there came out as %v", err)
	}
}
