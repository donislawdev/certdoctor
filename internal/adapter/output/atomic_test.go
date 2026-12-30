package output

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestADeviceIsRefusedWithAnAnswerRatherThanAFailureFurtherIn covers a
// destination somebody will reasonably ask for.
//
// "Send this nowhere" is an ordinary thing to want, and it used to be answered
// by whatever the atomic write hit first. Measured on both systems: /dev/null
// produced "open /dev/.certdoctor-report-...: permission denied", naming a
// directory the person never mentioned, and NUL produced "Cannot create a file
// when that file already exists" while they were trying to create one. Both
// true, neither an answer.
//
// The device name is per platform and the behaviour is not. os.Stat reports NUL
// on Windows and /dev/null elsewhere the same way, as a character device, which
// is what makes one check enough.
func TestADeviceIsRefusedWithAnAnswerRatherThanAFailureFurtherIn(t *testing.T) {
	device := "/dev/null"
	if runtime.GOOS == "windows" {
		device = "NUL"
	}

	err := WriteFile(device, []byte("{\"schema_version\":\"1.0\"}\n"))
	if err == nil {
		t.Fatalf("writing a report to %s reported success", device)
	}
	for _, want := range []string{"device", "standard output"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message does not mention %q: %v", want, err)
		}
	}
	// Nothing was created on the way to finding out.
	if leftovers, _ := filepath.Glob(".certdoctor-report-*"); len(leftovers) > 0 {
		t.Errorf("refusing a device left files behind: %v", leftovers)
	}
}

// TestARemovalThatFailsIsReportedRatherThanSwallowed covers the clean up path
// after a failed write.
//
// The result of removing the temporary file used to be discarded. That is this
// program's one promise broken in the quietest way there is - the only file
// certdoctor creates is a report at a path a person named, and a leftover
// .certdoctor-report-* is not that. The message named the write that had failed
// and said nothing about what was still lying in the directory.
//
// Removing a file that is not there is the one way to make the call fail on
// every platform. The three real ways - a handle held open by a scanner, a
// permission withdrawn mid-run, a file system that went away - are not
// reachable portably, which is why the branch went untested in the first place.
func TestARemovalThatFailsIsReportedRatherThanSwallowed(t *testing.T) {
	err := removeTemporary(filepath.Join(t.TempDir(), "was-never-created"))
	if err == nil {
		t.Fatal("a removal that failed returned no error, so a leftover file would never be mentioned")
	}
	if !strings.Contains(err.Error(), "still there") {
		t.Errorf("the message does not say the file is still there: %v", err)
	}
}

func TestTheReportLandsAtTheNamedPath(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "report.json")
	want := []byte("{\"schema_version\":\"1.0\"}\n")

	if err := WriteFile(path, want); err != nil {
		t.Fatalf("writing failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the report is not at the path it was given: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("the file holds %q, want %q", got, want)
	}
}

// TestNoTemporaryFileSurvivesASuccessfulWrite is the half of atomicity people
// forget. A rename that left the temporary file behind would still produce a
// correct report and would litter the user's directory every time they ran the
// tool.
func TestNoTemporaryFileSurvivesASuccessfulWrite(t *testing.T) {
	directory := t.TempDir()

	if err := WriteFile(filepath.Join(directory, "report.txt"), []byte("x")); err != nil {
		t.Fatalf("writing failed: %v", err)
	}
	left := namesIn(t, directory)
	if len(left) != 1 || left[0] != "report.txt" {
		t.Errorf("the directory holds %v, want only report.txt", left)
	}
}

// TestAFailedWriteLeavesTheDirectoryAsItWas covers the failure path. The tool
// creates exactly one file when it succeeds and none when it does not - a rule
// that only means something if somebody checked the second half.
func TestAFailedWriteLeavesTheDirectoryAsItWas(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "no-such-directory", "report.txt")

	if err := WriteFile(missing, []byte("x")); err == nil {
		t.Fatal("writing into a directory that does not exist reported success")
	}
	if left := namesIn(t, directory); len(left) != 0 {
		t.Errorf("a failed write left %v behind", left)
	}
}

// TestAFailedRenameLeavesNoTemporaryFileBehind covers the branch that decides
// whether this tool litters somebody's directory.
//
// WHY IT WAS MISSING AND HOW IT WAS FOUND. Every guard in the repository was
// green while the failure branches of the only function allowed to write a file
// had never been executed - the package sat at the lowest coverage in the tree
// and nobody had looked. The write guard cannot see this: it scans the
// allowlist statically and has no opinion about whether a file is cleaned up
// afterwards.
//
// The rename is made to fail by pointing it at an existing DIRECTORY, which
// both platforms refuse, rather than by any trick with permissions that would
// behave differently on one of them.
func TestAFailedRenameLeavesNoTemporaryFileBehind(t *testing.T) {
	directory := t.TempDir()
	occupied := filepath.Join(directory, "report.txt")
	if err := os.Mkdir(occupied, 0o755); err != nil {
		t.Fatalf("setting the destination up as a directory failed: %v", err)
	}

	// IT REACHES PAST THE PRE-FLIGHT REFUSAL ON PURPOSE - P3-7 put one in front
	// of WriteFile, and this test is about what happens when it did not see the
	// problem: a destination that becomes a directory between the check and the
	// rename, or a run interrupted mid-write. The courtesy is checked one test
	// down; this is the guarantee.
	if err := writeAndRename(occupied, []byte("x")); err == nil {
		t.Fatal("renaming onto a directory reported success")
	}

	// The directory we created is expected to still be there. Anything else is
	// a temporary file this program failed to clean up after itself.
	for _, name := range namesIn(t, directory) {
		if name != "report.txt" {
			t.Errorf("a failed write left %q behind - certdoctor creates exactly one file and only where it was told", name)
		}
	}
}

// TestFinishReportsAFailureRatherThanReturningNil reaches the inner function
// directly, because a handle that has already been closed is the only way to
// make a write fail that behaves the same on every platform.
//
// The value is narrow and worth stating: it proves the error paths return an
// error at all. A version that closed the handle and returned nil would leave
// WriteFile renaming a file whose contents never arrived - the exact outcome
// the sync in that function exists to rule out.
func TestFinishReportsAFailureRatherThanReturningNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "already-closed")
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating the file failed: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("closing it failed: %v", err)
	}

	if err := finish(file, []byte("x")); err == nil {
		t.Error("writing through a closed handle reported success")
	}
}

// TestTheFailureSaysWhichPathItWas keeps the message useful. A person who
// pointed the tool at an unwritable place needs to see which place.
func TestTheFailureSaysWhichPathItWas(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "no-such-directory", "report.txt")

	err := WriteFile(missing, []byte("x"))
	if err == nil {
		t.Fatal("writing into a directory that does not exist reported success")
	}
	if !strings.Contains(err.Error(), "report.txt") {
		t.Errorf("the failure does not name the path: %v", err)
	}
}

// TestAnExistingReportIsReplacedWholesale covers the second run into the same
// path. A write that appended, or that left the tail of a longer previous
// report behind, would produce a file that parses and lies.
func TestAnExistingReportIsReplacedWholesale(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "report.txt")

	if err := WriteFile(path, []byte("a much longer earlier report")); err != nil {
		t.Fatalf("the first write failed: %v", err)
	}
	if err := WriteFile(path, []byte("short")); err != nil {
		t.Fatalf("the second write failed: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading back failed: %v", err)
	}
	if string(got) != "short" {
		t.Errorf("the file holds %q after being overwritten", got)
	}
}

// TestTheReportIsNotWorldReadable is skipped on Windows, where the permission
// bits are not the mechanism and asserting them would be checking nothing while
// looking like a check.
func TestTheReportIsNotWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode bits are not how access is decided here")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "report.txt")

	if err := WriteFile(path, []byte("internal host names and paths")); err != nil {
		t.Fatalf("writing failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the report is not there: %v", err)
	}
	if mode := info.Mode().Perm(); mode != reportPermissions {
		t.Errorf("the report is mode %o, want %o - it carries internal names and paths", mode, reportPermissions)
	}
}

func namesIn(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("reading %s: %v", directory, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// TestADirectoryIsRefusedWithAnAnswerRatherThanTheOperatingSystemsWords is P3-7.
//
// MEASURED ON THIS MACHINE 2026-08-27 BEFORE THE FIX. "--out ." said:
//
//	moving the finished report to .: rename .\.certdoctor-report-1719771881 .:
//	Access is denied.
//
// Every word of that is true and none of it is the answer. It names a temporary
// file the person never mentioned, and it says access when the problem is that a
// directory is not a file - so a reader goes and looks at permissions. Naming a
// directory is an ordinary slip, especially with tab completion.
func TestADirectoryIsRefusedWithAnAnswerRatherThanTheOperatingSystemsWords(t *testing.T) {
	directory := t.TempDir()

	err := WriteFile(directory, []byte("report"))
	if err == nil {
		t.Fatal("a directory was accepted as a destination for the report")
	}
	if !strings.Contains(err.Error(), "is a directory rather than a file") {
		t.Errorf("the refusal does not say what is wrong: %v", err)
	}
	if strings.Contains(err.Error(), "certdoctor-report-") {
		t.Errorf("the refusal names a temporary file nobody asked for: %v", err)
	}
	// AND NOTHING WAS LEFT BEHIND. The refusal happens before a temporary file
	// exists, which is the reason it is at the top of WriteFile rather than
	// wrapped around the failure further in.
	entries, readErr := os.ReadDir(directory)
	if readErr != nil {
		t.Fatalf("reading the directory back: %v", readErr)
	}
	if len(entries) != 0 {
		t.Errorf("the refused write left %d file(s) in the directory", len(entries))
	}

	// THE TWIN. An ordinary path inside that directory still works, or this rule
	// would refuse every destination.
	if err := WriteFile(filepath.Join(directory, "report.json"), []byte("report")); err != nil {
		t.Errorf("an ordinary path was refused: %v", err)
	}
}

// TestTheSettingsAreReplacedWholeOrLeftAlone covers the third kind of file:
// written where there was none and over the ones before, readable by their
// owner alone, with no temporary file left either way - and refused in words
// about settings where a directory of that name stands in the way.
func TestTheSettingsAreReplacedWholeOrLeftAlone(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "settings.json")
	for _, data := range []string{`{"version": 1, "language": "pl"}`, `{}`} {
		if err := WriteSettings(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != data {
			t.Fatalf("the file holds %q (%v), want %q", got, err, data)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != settingsPermissions {
		t.Errorf("the settings are created with mode %o, want %o", info.Mode().Perm(), settingsPermissions)
	}
	taken := filepath.Join(directory, "taken")
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteSettings(taken, nil); err == nil || !strings.Contains(err.Error(), "settings file") {
		t.Errorf("over a directory the settings are answered %v", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 2 {
		t.Errorf("the directory holds %v (%v), want the settings and the directory in the way", entries, err)
	}
}

// TestWhatAssistantsMayDoIsKeptInAFolderOfItsOwn covers the fourth kind of
// file: its folder is made the first time, only that one, and both are the
// person's own.
func TestWhatAssistantsMayDoIsKeptInAFolderOfItsOwn(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".certdoctor", "assistants.json")
	for _, data := range []string{"one", "two"} {
		if err := WritePermission(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data {
			t.Fatalf("the file holds %q (%v), want %q", got, err, data)
		}
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %v (%v), want the one file", entries, err)
	}
	if runtime.GOOS != "windows" {
		for at, want := range map[string]os.FileMode{path: permissionPermissions, filepath.Dir(path): permissionFolder} {
			if info, err := os.Stat(at); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v, %v, want the mode %o", at, info, err, want)
			}
		}
	}
	nowhere := filepath.Join(home, "nothing there")
	if err := WritePermission(filepath.Join(nowhere, ".certdoctor", "assistants.json"), nil); err == nil {
		t.Error("a home folder that is not there was made up")
	}
	if _, err := os.Stat(nowhere); err == nil {
		t.Error("a folder above the one of the file was made")
	}
	if err := WritePermission(home, nil); err == nil || !strings.Contains(err.Error(), "permission for AI assistants") {
		t.Errorf("over a directory the permission is answered %v", err)
	}
}

// TestANewFileIsNeverWrittenOverAnything is the promise behind a file whose name
// an assistant chose: a file, an empty file, a folder and a link that leads
// nowhere all stand where they stood.
func TestANewFileIsNeverWrittenOverAnything(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "report.html")
	if err := WriteNew(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	empty, folder, link := filepath.Join(directory, "empty"), filepath.Join(directory, "folder"), filepath.Join(directory, "link")
	if err := errors.Join(os.WriteFile(empty, nil, 0o600), os.Mkdir(folder, 0o700)); err != nil {
		t.Fatal(err)
	}
	taken := []string{path, empty, folder}
	if err := os.Symlink(filepath.Join(directory, "leads nowhere"), link); err == nil {
		taken = append(taken, link)
	}
	before, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range taken {
		if err := WriteNew(at, []byte("second")); !errors.Is(err, ErrTaken) {
			t.Errorf("%s was answered %v, want that something is there", at, err)
		}
	}
	after, err := os.ReadDir(directory)
	if err != nil || len(after) != len(before) {
		t.Errorf("the folder holds %v (%v), and held %v", after, err, before)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "first" {
		t.Errorf("the first report now holds %q (%v)", got, err)
	}
	if got, err := os.ReadFile(empty); err != nil || len(got) != 0 {
		t.Errorf("the empty file now holds %q (%v)", got, err)
	}
	if err := WriteNew(filepath.Join(directory, "nothing there", "report.html"), nil); err == nil || errors.Is(err, ErrTaken) {
		t.Errorf("a folder that is not there was answered %v", err)
	}
}

// TestANameTakenForAReportThatFailedIsGivenBack - our own empty file goes, and
// one somebody filled in the meantime stays.
func TestANameTakenForAReportThatFailedIsGivenBack(t *testing.T) {
	directory := t.TempDir()
	ours, theirs := filepath.Join(directory, "ours"), filepath.Join(directory, "theirs")
	if err := errors.Join(os.WriteFile(ours, nil, 0o600), os.WriteFile(theirs, []byte("mine"), 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{ours, theirs, filepath.Join(directory, "never there")} {
		if err := removeReserved(at); err != nil {
			t.Errorf("%s: %v", at, err)
		}
	}
	if _, err := os.Stat(ours); err == nil {
		t.Error("the empty file taken for the report is still there")
	}
	if got, err := os.ReadFile(theirs); err != nil || string(got) != "mine" {
		t.Errorf("a file with something in it now holds %q (%v)", got, err)
	}
}
