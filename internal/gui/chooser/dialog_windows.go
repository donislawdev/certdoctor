//go:build windows

package chooser

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// THIS FILE IS ON TWO GUARDS' LISTS - unsafeAllowlist and
// externalImportAllowlist - by the owner's decision of 2026-12-22, recorded
// with ADR178. It is also the one file allowed to call a function by its
// address (systemchooser_test.go).

// The two procedures golang.org/x/sys/windows has no typed call for. Both
// libraries are taken from the system directory and nowhere else.
var (
	coCreateInstance            = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	shCreateItemFromParsingName = windows.NewLazySystemDLL("shell32.dll").NewProc("SHCreateItemFromParsingName")
)

// The class of the dialog and the two interfaces it is used through, from
// ShObjIdl_core.h of the Windows SDK 10.0.28000.0, read 2026-12-22.
var (
	classFileOpenDialog = windows.GUID{Data1: 0xDC1C5A9C, Data2: 0xE88A, Data3: 0x4DDE,
		Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	interfaceFileDialog = windows.GUID{Data1: 0x42F85136, Data2: 0xDB7E, Data3: 0x439C,
		Data4: [8]byte{0x85, 0xF1, 0xE4, 0x07, 0x5D, 0x13, 0x5F, 0xC8}}
	interfaceShellItem = windows.GUID{Data1: 0x43826D1E, Data2: 0xE718, Data3: 0x42EE,
		Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE}}
)

// The places of the methods used here in the table each object carries, in the
// order the same header declares them: IUnknown first, then IModalWindow and
// IFileDialog, or IShellItem. Nothing checks them while the program builds, and
// a wrong one calls another method - so a test sets a real dialog up and reads
// it back.
const (
	methodRelease    = 2
	methodShow       = 3
	methodSetOptions = 9
	methodGetOptions = 10
	methodSetFolder  = 12
	methodSetTitle   = 17
	methodGetResult  = 20

	itemMethodGetDisplayName = 5
)

// What the dialog is asked to be, from the same header.
//
// Held to the file system, because a phone or a place inside an archive has no
// path to answer with. And kept out of the recent documents list, which is a
// link written on disk that nobody asked this program for.
const (
	optionPickFolders     = 0x20
	optionForceFileSystem = 0x40
	optionNotToRecent     = 0x2000000

	displayFileSystemPath = 0x80058000
)

// The two answers told apart from the rest: cancelled is
// HRESULT_FROM_WIN32(ERROR_CANCELLED), what Show answers when the person closes
// the dialog without choosing, and alreadySetUp is S_FALSE, COM set up on this
// thread before.
const (
	cancelled    = 0x800704C7
	alreadySetUp = syscall.Errno(1)
)

// comObject is what COM hands out: its first word points at the table of its
// methods. The table is read as an array longer than either interface needs,
// and only the places named above are ever read.
type comObject struct {
	methods *[32]uintptr
}

// call calls the method at a place of the object's table and answers with its
// HRESULT.
//
//go:uintptrescapes
func (o *comObject) call(method int, args ...uintptr) uint32 {
	result, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return hresult(result)
}

// hresult is the HRESULT a call left in its register: 32 bits, and what the
// rest of the register holds is not promised.
func hresult(register uintptr) uint32 {
	return uint32(register) //nolint:gosec // G115: the cut is the point, an HRESULT is 32 bits
}

// failed reads an HRESULT: a failure has the top bit set.
func failed(result uint32) bool { return result&0x80000000 != 0 }

// Ask shows the folder dialog of File Explorer over the window question.Parent
// names and waits for a person to answer.
//
// IT TAKES THE THREAD OF THE GOROUTINE IT IS CALLED ON AND NEVER GIVES IT BACK.
// COM is set up for a thread, and the dialog's windows and the shell extensions
// it loads live on that thread. So the goroutine is one that ends soon after
// (askBeside in the window), and Go then ends the thread with it, together with
// whatever the shell left there, instead of handing it to other work.
//
// Windows keeps the window the dialog stands over still until it closes, so
// nothing there can be pressed meanwhile and asked is only looked at once,
// before the dialog appears.
func Ask(asked context.Context, question Question) Answer {
	runtime.LockOSThread()
	dialog, done, ok := prepared(question)
	if !ok {
		return Answer{Unanswered: true}
	}
	defer done()
	if asked.Err() != nil {
		return Answer{}
	}
	return shown(dialog, question.Parent)
}

// prepared is a dialog set up for a question and not shown yet, with what lets
// go of it and of COM on this thread - or false when this computer has none,
// which is Windows Server without its desktop.
func prepared(question Question) (*comObject, func(), bool) {
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err != nil && !errors.Is(err, alreadySetUp) {
		return nil, nil, false
	}
	var dialog *comObject
	made, _, _ := coCreateInstance.Call(uintptr(unsafe.Pointer(&classFileOpenDialog)), 0, windows.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&interfaceFileDialog)), uintptr(unsafe.Pointer(&dialog)))
	if failed(hresult(made)) || dialog == nil {
		windows.CoUninitialize()
		return nil, nil, false
	}
	done := func() {
		dialog.call(methodRelease)
		windows.CoUninitialize()
	}
	if !put(dialog, question) {
		done()
		return nil, nil, false
	}
	return dialog, done, true
}

// put gives the dialog the question. False when it would not take that it
// chooses folders, since it would then answer with a file.
//
// What it answers to its title and its first folder is not heard: each only
// makes the dialog easier to use, and one that refused either still answers the
// question right.
func put(dialog *comObject, question Question) bool {
	var options uint32
	if failed(dialog.call(methodGetOptions, uintptr(unsafe.Pointer(&options)))) {
		return false
	}
	options |= optionPickFolders | optionForceFileSystem | optionNotToRecent
	if failed(dialog.call(methodSetOptions, uintptr(options))) {
		return false
	}
	if title, err := windows.UTF16PtrFromString(question.Title); err == nil {
		dialog.call(methodSetTitle, uintptr(unsafe.Pointer(title)))
	}
	if folder := itemAt(question.In); folder != nil {
		dialog.call(methodSetFolder, uintptr(unsafe.Pointer(folder)))
		folder.call(methodRelease)
	}
	return true
}

// itemAt is the item of the shell at path, or nil for no path and for one the
// shell cannot name - a folder that is gone.
func itemAt(path string) *comObject {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil || path == "" {
		return nil
	}
	var item *comObject
	made, _, _ := shCreateItemFromParsingName.Call(uintptr(unsafe.Pointer(name)), 0,
		uintptr(unsafe.Pointer(&interfaceShellItem)), uintptr(unsafe.Pointer(&item)))
	if failed(hresult(made)) {
		return nil
	}
	return item
}

// shown shows a dialog over the window parent and reads the answer. A dialog
// that ends some way other than a person choosing or cancelling is Unanswered,
// and so is a choice that names no path.
func shown(dialog *comObject, parent uintptr) Answer {
	ended := dialog.call(methodShow, parent)
	if ended == cancelled {
		return Answer{}
	}
	var item *comObject
	if failed(ended) || failed(dialog.call(methodGetResult, uintptr(unsafe.Pointer(&item)))) || item == nil {
		return Answer{Unanswered: true}
	}
	defer item.call(methodRelease)
	path := pathOf(item)
	return Answer{Path: path, Unanswered: path == ""}
}

// pathOf is the path an item of the shell names on a disk, or nothing for an
// item that has none. The text is COM's, copied and given back.
func pathOf(item *comObject) string {
	var text *uint16
	if failed(item.call(itemMethodGetDisplayName, displayFileSystemPath, uintptr(unsafe.Pointer(&text)))) {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(text))
	return windows.UTF16PtrToString(text)
}
