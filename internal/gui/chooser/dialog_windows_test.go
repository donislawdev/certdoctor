//go:build windows

package chooser

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The places a dialog is read back by, from the same header as the ones in
// dialog_windows.go and used by nothing but these tests.
const (
	methodSetDefaultFolder = 11
	methodGetFolder        = 13
)

// refused is E_FAIL, what a method that did not work answers with.
const refused = 0x80004005

// thisPC is the shell's name of a place that is on no disk, so it has no path.
const thisPC = "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"

// TestTheDialogOfWindowsHoldsWhatItWasAskedFor sets a real dialog up and reads
// it back without showing it. The dialog is asked through the places of its
// methods, which come from a header, and nothing checks them while the program
// builds: a wrong one calls another method, one that may take the same
// arguments and answer success.
//
// The title has no method that reads it. It was seen on a screen, 2026-12-22.
func TestTheDialogOfWindowsHoldsWhatItWasAskedFor(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	folder := t.TempDir()

	dialog, done, ok := prepared(Question{Title: "The folder to save in", In: folder})
	if !ok {
		t.Fatal("no dialog could be set up here, and every Windows with a desktop has one - so nothing was held")
	}
	defer done()
	var options uint32
	if failed(dialog.call(methodGetOptions, uintptr(unsafe.Pointer(&options)))) {
		t.Fatal("the dialog does not say its options")
	}
	for name, option := range map[string]uint32{"chooses folders": optionPickFolders,
		"stays on the file system": optionForceFileSystem, "leaves the recent documents alone": optionNotToRecent} {
		if options&option == 0 {
			t.Errorf("the dialog does not say it %s: its options are %#x", name, options)
		}
	}

	// SetDefaultFolder stands one place before SetFolder, and before a dialog
	// is shown the two read alike. So another folder is given as the default
	// after ours, and ours has to be the one still read.
	parent := itemAt(filepath.Dir(folder))
	if parent == nil {
		t.Fatalf("the shell does not know %s", filepath.Dir(folder))
	}
	defer parent.call(methodRelease)
	dialog.call(methodSetDefaultFolder, uintptr(unsafe.Pointer(parent)))
	if at := opensIn(dialog); !sameFolder(t, at, folder) {
		t.Errorf("the dialog would open in %q, and it was given %q", at, folder)
	}

	// The other half of the pair: given a folder that is gone, the dialog is
	// set up all the same and opens somewhere else.
	other, otherDone, ok := prepared(Question{In: filepath.Join(folder, "gone")})
	if !ok {
		t.Fatal("a folder that is gone left the person without a dialog")
	}
	defer otherDone()
	if at := opensIn(other); at != "" && sameFolder(t, at, folder) {
		t.Errorf("a dialog given another folder would open in %q too, so what is read is not what was given", at)
	}
}

// opensIn is the folder a dialog would open in, or nothing.
func opensIn(dialog *comObject) string {
	var item *comObject
	if failed(dialog.call(methodGetFolder, uintptr(unsafe.Pointer(&item)))) || item == nil {
		return ""
	}
	defer item.call(methodRelease)
	return pathOf(item)
}

// sameFolder is whether two paths name one folder, which the short name of the
// temporary directory and the long one the shell answers with both do.
func sameFolder(t *testing.T, a, b string) bool {
	t.Helper()
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	if err != nil {
		t.Fatalf("the folder given to the dialog is gone: %v", err)
	}
	return os.SameFile(first, second)
}

// standIn is an object of the test's own, with its functions at the places the
// real one has its methods. Kept in a variable of the package while it is
// used, because what is called holds its address as a number.
var standIn *comObject

// answering makes standIn a dialog that ends with ended and gives item, with
// given as what giving it answered.
func answering(ended, given uint32, item *comObject) *comObject {
	standIn = &comObject{methods: new([32]uintptr)}
	standIn.methods[methodShow] = syscall.NewCallback(func(_ *comObject, _ uintptr) uintptr { return uintptr(ended) })
	standIn.methods[methodGetResult] = syscall.NewCallback(func(_ *comObject, out **comObject) uintptr {
		*out = item
		return uintptr(given)
	})
	return standIn
}

// TestWhatComesOfTheDialog reads every way a dialog can end. A person who
// closed it changed their mind, and everything else that names no folder is
// asked again in the toolkit's dialog rather than taken for that.
func TestWhatComesOfTheDialog(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, done, ok := prepared(Question{})
	if !ok {
		t.Fatal("COM could not be set up on this thread")
	}
	defer done()
	folder := t.TempDir()

	if got := shown(answering(0, 0, itemAt(folder)), 0); got.Unanswered || !sameFolder(t, got.Path, folder) {
		t.Errorf("choosing %s ended %+v", folder, got)
	}
	nowhere := itemAt(thisPC)
	if nowhere == nil {
		t.Fatal("the shell does not know This PC, so a place without a path was not tried")
	}
	for name, c := range map[string]struct {
		dialog *comObject
		want   Answer
	}{
		"closed without choosing":    {answering(cancelled, 0, nil), Answer{}},
		"ended some other way":       {answering(refused, 0, nil), Answer{Unanswered: true}},
		"chosen and not to be read":  {answering(0, refused, nil), Answer{Unanswered: true}},
		"chosen and nothing given":   {answering(0, 0, nil), Answer{Unanswered: true}},
		"chosen where no path leads": {answering(0, 0, nowhere), Answer{Unanswered: true}},
	} {
		standIn = c.dialog
		if got := shown(c.dialog, 0); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// TestADialogThatWouldChooseAFileIsNotUsed - a dialog that does not take that
// it chooses folders would answer with a file, so it is no dialog. One that
// takes it keeps the options it came with.
func TestADialogThatWouldChooseAFileIsNotUsed(t *testing.T) {
	const cameWith = 0x800
	var set uint32
	dialog := func(reads, takes uint32) *comObject {
		standIn = &comObject{methods: new([32]uintptr)}
		standIn.methods[methodGetOptions] = syscall.NewCallback(func(_ *comObject, out *uint32) uintptr {
			*out = cameWith
			return uintptr(reads)
		})
		standIn.methods[methodSetOptions] = syscall.NewCallback(func(_ *comObject, options uintptr) uintptr {
			set = uint32(options)
			return uintptr(takes)
		})
		standIn.methods[methodSetTitle] = syscall.NewCallback(func(_ *comObject, _ *uint16) uintptr { return refused })
		return standIn
	}
	if put(dialog(refused, 0), Question{}) || put(dialog(0, refused), Question{}) {
		t.Error("a dialog that did not take its options was used")
	}
	// What it says to its title is not heard.
	if !put(dialog(0, 0), Question{Title: "The folder to save in"}) {
		t.Error("a dialog that refused its title was not used")
	}
	if set != cameWith|optionPickFolders|optionForceFileSystem|optionNotToRecent {
		t.Errorf("the options set are %#x, want the ones it came with and ours", set)
	}
}

// TestAQuestionNobodyAsksAnyMoreShowsNothing - the window stopped waiting
// before the dialog was up, so none appears. Ten seconds without an answer is
// a dialog standing on the screen of whoever runs this.
func TestAQuestionNobodyAsksAnyMoreShowsNothing(t *testing.T) {
	asked, leave := context.WithCancel(context.Background())
	leave()
	answered := make(chan Answer, 1)
	go func() { answered <- Ask(asked, Question{Title: "The folder to save in"}) }()
	select {
	case got := <-answered:
		if got != (Answer{}) {
			t.Errorf("the question ended %+v, want nothing chosen", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the question has not ended in ten seconds: a dialog was shown for nobody")
	}
}
