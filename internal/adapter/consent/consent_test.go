package consent

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
)

// written is a writer that makes the folder and puts the file there, standing in
// for internal/adapter/output, which this package may not see.
func written(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func here(string) bool { return false }

func storeIn(t *testing.T) Store {
	t.Helper()
	return At(filepath.Join(t.TempDir(), assistants.FolderName, assistants.FileName), written, here)
}

// TestNothingIsAllowedUntilItIsWritten - no file, a damaged one, one that is not
// a file and one far too long all allow nothing, and only the first is no error.
func TestNothingIsAllowedUntilItIsWritten(t *testing.T) {
	s := storeIn(t)
	if p, err := s.Load(); err != nil || !reflect.DeepEqual(p, assistants.Permission{}) {
		t.Fatalf("no file was read as %+v, %v", p, err)
	}
	want := assistants.Permission{Read: true, Diagnose: true, Hosts: []string{"*.example.com"}}
	if p, err := s.Change(func(p assistants.Permission, unusable error) (assistants.Permission, error) {
		if unusable != nil || p.Read {
			t.Errorf("the first change was handed %+v, %v", p, unusable)
		}
		return want, nil
	}); err != nil || !reflect.DeepEqual(p, want) {
		t.Fatalf("the change answered %+v, %v", p, err)
	}
	if p, err := s.Load(); err != nil || !reflect.DeepEqual(p, want) {
		t.Fatalf("what was written was read as %+v, %v", p, err)
	}
	for what, content := range map[string]string{
		"cut in the middle": `{"schema":1,"read":tr`,
		"empty":             "",
		"far too long":      strings.Repeat(" ", assistants.MaxFile+1),
	} {
		if err := os.WriteFile(s.Path(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err := s.Load(); err == nil || !reflect.DeepEqual(p, assistants.Permission{}) || !strings.Contains(err.Error(), s.Path()) {
			t.Errorf("a file %s was read as %+v, %v", what, p, err)
		}
	}
	// Giving the permission again is what the message says to do, so a change
	// over a damaged file works and is told what was wrong with it.
	if _, err := s.Change(func(p assistants.Permission, unusable error) (assistants.Permission, error) {
		if unusable == nil {
			t.Error("a change over a damaged file was not told of it")
		}
		return want, nil
	}); err != nil {
		t.Error(err)
	}
	if err := os.Remove(s.Path()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.Path(), 0o700); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Load(); err == nil || p.Read {
		t.Errorf("a folder in the place of the file was read as %+v, %v", p, err)
	}
}

// TestADamagedFileIsNotAskedForAgain: only a file that cannot be read may be
// readable in a moment. The window asks on the thread it draws on, and a pause
// there is a window that stands still.
func TestADamagedFileIsNotAskedForAgain(t *testing.T) {
	s := storeIn(t)
	if err := written(s.Path(), []byte("{")); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		if _, err := s.Load(); err == nil || time.Since(began) != 0 {
			t.Errorf("a damaged file took %v and gave %v", time.Since(began), err)
		}
	})
	if err := errors.Join(os.Remove(s.Path()), os.Mkdir(s.Path(), 0o700)); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		if _, err := s.Load(); err == nil || time.Since(began) != (attempts-1)*pause {
			t.Errorf("a file that cannot be read took %v and gave %v", time.Since(began), err)
		}
	})
}

// TestAChangeThatCannotBeKeptChangesNothing - a refusal of the caller, a list
// that does not fit and a disk that says no.
func TestAChangeThatCannotBeKeptChangesNothing(t *testing.T) {
	s := storeIn(t)
	was := assistants.Permission{Read: true}
	allow := func(p assistants.Permission) func(assistants.Permission, error) (assistants.Permission, error) {
		return func(assistants.Permission, error) (assistants.Permission, error) { return p, nil }
	}
	if _, err := s.Change(allow(was)); err != nil {
		t.Fatal(err)
	}
	mine := errors.New("mine")
	if _, err := s.Change(func(p assistants.Permission, _ error) (assistants.Permission, error) { return p, mine }); !errors.Is(err, mine) {
		t.Errorf("the refusal of the caller came back as %v", err)
	}
	if _, err := s.Change(allow(assistants.Permission{Hosts: make([]string, assistants.MaxHosts+1)})); err == nil {
		t.Error("a list that does not fit was kept")
	}
	full := errors.New("no space left")
	asked := 0
	broken := At(s.Path(), func(string, []byte) error { asked++; return full }, here)
	if _, err := broken.Change(allow(assistants.Permission{})); !errors.Is(err, full) || !strings.Contains(err.Error(), s.Path()) {
		t.Errorf("a disk that says no was answered with %v", err)
	}
	if asked != attempts {
		t.Errorf("the disk was asked %d times, want %d", asked, attempts)
	}
	if p, err := s.Load(); err != nil || !reflect.DeepEqual(p, was) {
		t.Errorf("after the failures the permission is %+v, %v", p, err)
	}
	// One that says no for a moment only.
	asked = 0
	held := At(s.Path(), func(path string, data []byte) error {
		if asked++; asked < attempts {
			return full
		}
		return written(path, data)
	}, here)
	if _, err := held.Change(allow(assistants.Permission{})); err != nil {
		t.Errorf("a file held for a moment: %v", err)
	}
}

// TestTheFileIsInTheHomeOfTheAccount, and an account without one is told what
// to set.
func TestTheFileIsInTheHomeOfTheAccount(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s, err := Open(written, here)
	if err != nil || s.Path() != filepath.Join(home, ".certdoctor", "assistants.json") {
		t.Errorf("the file is at %s, %v", s.Path(), err)
	}
	for _, none := range []string{"", "somewhere"} {
		t.Setenv("HOME", none)
		t.Setenv("USERPROFILE", none)
		if s, err := Open(written, here); err == nil {
			t.Errorf("a home of %q put the file at %s", none, s.Path())
		}
	}
}

// TestAFolderThatHoldsTooMuchIsNotOpened walks up from the folder of the
// reports: that one is taken, and every one from the home up is not.
func TestAFolderThatHoldsTooMuchIsNotOpened(t *testing.T) {
	home := t.TempDir()
	if followed, err := filepath.EvalSymlinks(home); err == nil {
		home = followed
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	s, err := Open(written, func(path string) bool { return strings.HasPrefix(path, "//") })
	if err != nil {
		t.Fatal(err)
	}
	reports, file := filepath.Join(home, "reports"), filepath.Join(home, "a file")
	for _, folder := range []string{reports, filepath.Dir(s.Path())} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Folder(reports); err != nil || got != reports {
		t.Errorf("a folder made for reports: %s, %v", got, err)
	}
	t.Chdir(home)
	if got, err := s.Folder("reports"); err != nil || got != reports {
		t.Errorf("the same by a short name: %s, %v", got, err)
	}
	root := filepath.VolumeName(home) + string(filepath.Separator)
	for folder, says := range map[string]string{
		"":                                   "cannot be worked out",
		"//server/reports":                   "another computer",
		filepath.Join(home, "nothing there"): "no folder at that path",
		file:                                 "it is a file",
		root:                                 "whole disk",
		home:                                 "whole home folder",
		filepath.Dir(home):                   "whole home folder",
		filepath.Dir(s.Path()):               "these permissions",
	} {
		if got, err := s.Folder(folder); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%q was opened as %q, %v, want a refusal saying %q", folder, got, err, says)
		}
	}
	link := filepath.Join(reports, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Skipf("this account cannot make a link: %v", err)
	}
	if got, err := s.Folder(link); err == nil {
		t.Errorf("a link to the home was opened as %q", got)
	}
}

// TestOnlyOrdinaryFilesOfTheFolderAreNamedAndReached. A link leads out of it,
// which is what the folder is there to prevent.
func TestOnlyOrdinaryFilesOfTheFolderAreNamedAndReached(t *testing.T) {
	home := t.TempDir()
	s := At(filepath.Join(home, assistants.FolderName, assistants.FileName), nil, func(string) bool { return false })
	folder := filepath.Join(home, "reports")
	for _, dir := range []string{folder, filepath.Join(folder, "deeper")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"b.json", "a.html"} {
		if err := os.WriteFile(filepath.Join(folder, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(home, "secret.pem")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := []string{"deeper", "../secret.pem", "deeper/x", "", ".", ".."}
	if err := os.Symlink(outside, filepath.Join(folder, "link.json")); err == nil {
		refused = append(refused, "link.json")
	} else if runtime.GOOS != "windows" {
		t.Fatal(err) // Windows lets only some accounts make one
	}
	names, err := s.Names(folder)
	if err != nil || !slices.Equal(names, []string{"a.html", "b.json"}) {
		t.Errorf("the folder holds %q, %v", names, err)
	}
	for name, vacant := range map[string]bool{"a.html": false, "new.html": true} {
		path, free, err := s.Place(folder, name)
		if err != nil || free != vacant || path != filepath.Join(folder, name) {
			t.Errorf("%s is at %s, free %v, %v", name, path, free, err)
		}
	}
	for _, name := range refused {
		if path, _, err := s.Place(folder, name); err == nil {
			t.Errorf("%q was placed at %s", name, path)
		}
	}
	gone := filepath.Join(home, "gone")
	if _, err := s.Names(gone); err == nil {
		t.Error("a folder that is not there was listed")
	}
	if _, _, err := s.Place(gone, "a"); err == nil {
		t.Error("a file was placed in a folder that is not there")
	}
}
