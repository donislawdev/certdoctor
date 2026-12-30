// Package output puts a finished report at the path the user named - and, with
// --save-ca, one certificate at a second path the user named (ADR166). The
// window writes its own settings through it too (ADR187), and the server for AI
// assistants its two files: what a person allows them, and a report saved for
// one into the folder that person named (ADR195).
//
// This is the only package in certdoctor allowed to create a file, and the
// allowlist in the write guard names exactly one file inside it. That narrowness
// is the point: the promise on the first line of the README is that this tool
// diagnoses and never repairs, and a promise like that survives as long as there
// is exactly one place where writing is possible at all.
//
// Nothing here decides WHERE to write. The paths of a report and of a
// certificate arrive from the command line, having been named explicitly by a
// person, and the path of the settings from the window, which keeps them in the
// folder the system gives it. The path of what assistants may do comes from
// internal/adapter/consent, in the home folder, and a report saved for one from
// the server, in the folder a person opened to it. There is no default path, no
// fallback directory
// and no temporary file anywhere except beside the destination.
//
// THE SETTINGS ARE WRITTEN HERE RATHER THAN BY THE WINDOW so that there is one
// way this program writes a file: whole, or not at all. A second writer beside
// this one would be a second place where a crash can leave half a file.
package output

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// reportPermissions is what a finished report is created with.
//
// Readable and writable by its owner and nobody else. A report carries internal
// host names, file system paths and user names by design, so the restrictive
// mode is the right default and widening it is the reader's decision to make
// deliberately. On Windows this has little effect, and that is not a reason to
// drop it on the platforms where it does.
const reportPermissions = 0o600

// certificatePermissions is what a saved certificate is created with.
//
// READABLE BY EVERY ACCOUNT, unlike a report. A certificate of an authority is
// public by design - nothing in it needs hiding - and the commands that name it
// may run as another account: root on a home directory mounted over the network
// that maps root to nobody, or a service account. A file only its owner can read
// would turn a correct command there into "permission denied" and protect
// nothing.
const certificatePermissions = 0o644

// settingsPermissions is what the window's settings are created with: they hold
// the addresses a person asked the window to keep, and the folder their reports
// are in, which are theirs.
const settingsPermissions = 0o600

// permissionPermissions is what the file saying what AI assistants may do is
// created with, and permissionFolder the folder it is in. They are the person's
// own, and nobody else on the machine has a reason to read them.
const (
	permissionPermissions = 0o600
	permissionFolder      = 0o700
)

// destination is what differs between the kinds of file this package writes:
// the noun in its messages, what to do instead of naming a directory or
// a device, the temporary name, and the mode.
type destination struct {
	what         string
	forDirectory string
	forDevice    string
	temporary    string
	mode         os.FileMode
}

var (
	reportDestination = destination{
		what:         "report",
		forDirectory: "Give a path including a file name, or use - to send the report to standard output",
		forDevice:    "Use - to send the report to standard output, or give a path to a file",
		temporary:    ".certdoctor-report-*",
		mode:         reportPermissions,
	}
	certificateDestination = destination{
		what:         "certificate",
		forDirectory: "Give a path including a file name",
		forDevice:    "Give a path to a file",
		temporary:    ".certdoctor-certificate-*",
		mode:         certificatePermissions,
	}
	settingsDestination = destination{
		what:         "settings file",
		forDirectory: "Move that directory away and the settings can be kept again",
		forDevice:    "Move it away and the settings can be kept again",
		temporary:    ".certdoctor-settings-*",
		mode:         settingsPermissions,
	}
	permissionDestination = destination{
		what:         "permission for AI assistants",
		forDirectory: "Move that directory away and the permission can be kept again",
		forDevice:    "Move it away and the permission can be kept again",
		temporary:    ".certdoctor-assistants-*",
		mode:         permissionPermissions,
	}
)

// WriteFile puts data at path, atomically.
//
// The file appears under a temporary name in the destination's own directory
// and is renamed into place only after the bytes are on disk. Two things follow,
// and both matter more than the small cost:
//
//   - a run interrupted halfway leaves no file that looks complete. A half
//     written report is indistinguishable from a whole one to whoever opens it
//     next, and this tool exists to be believed.
//   - the temporary file is beside the destination rather than in a system
//     temporary directory, because a rename across file systems is not atomic
//     and would silently become a copy.
//
// A failure at any point removes the temporary file and returns. The
// destination is left exactly as it was.
func WriteFile(path string, data []byte) error {
	if err := refuseDevice(path, reportDestination); err != nil {
		return err
	}
	return writeAndRename(path, data)
}

// WriteSettings puts the window's settings at path, atomically, over the ones
// there before (ADR187).
func WriteSettings(path string, data []byte) error {
	if err := refuseDevice(path, settingsDestination); err != nil {
		return err
	}
	return writeAndRenameAs(path, data, settingsDestination)
}

// WritePermission puts what a person allows AI assistants at path, atomically,
// over what was allowed before (ADR195). The folder it is in is made the first
// time, and only that one: a home folder that is not there is not made up.
func WritePermission(path string, data []byte) error {
	if err := refuseDevice(path, permissionDestination); err != nil {
		return err
	}
	folder := filepath.Dir(path)
	if err := os.Mkdir(folder, permissionFolder); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("making the folder %s: %w", folder, err)
	}
	return writeAndRenameAs(path, data, permissionDestination)
}

// ErrTaken is a new file whose name something already has.
var ErrTaken = errors.New("something is already there, and nothing is ever written over it")

// WriteNew puts data at a path where nothing is yet, whole or not at all, and
// never over anything (ADR195 decision 3). It is for a file whose name an AI
// assistant chose: a person who names a report with --out means that file, and
// an assistant may be repeating what a page told it.
//
// THE NAME IS TAKEN FIRST AND FILLED AFTERWARDS. O_EXCL makes an empty file only
// where there is none, in one step of the system, so two writers cannot both
// find the name free - and a link standing there counts as something. The
// report then replaces our own empty file by the same rename every other write
// here ends with.
func WriteNew(path string, data []byte) error {
	reserved, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, reportPermissions)
	if err != nil {
		// Of a folder Windows mostly says that it exists and now and then that
		// it is a folder (measured 2026-12-30), so what stands there is asked.
		if _, nothing := os.Lstat(path); nothing == nil || errors.Is(err, fs.ErrExist) {
			return ErrTaken
		}
		return fmt.Errorf("making the file %s: %w", path, err)
	}
	if err := errors.Join(reserved.Close(), writeAndRenameAs(path, data, reportDestination)); err != nil {
		return errors.Join(err, removeReserved(path))
	}
	return nil
}

// removeReserved takes our empty file away after a write that failed. One with
// something in it is not ours any more, so it stays.
func removeReserved(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 0 {
		return nil
	}
	return removeTemporary(path)
}

// writeAndRename is the write itself, with the pre-flight refusal already done.
//
// IT IS ITS OWN FUNCTION SO THAT THE CLEANUP CAN BE TESTED - and that is not a
// convenience, it is the answer to OBS26. The branches that remove a temporary
// file after a failure had no test that executed them, because there was no
// portable way to make the write fail from inside this process: the one trick
// that worked - a destination that is already a directory - is now caught by
// refuseDevice before anything is created.
//
// AND THE BRANCHES STILL HAVE TO WORK. The pre-flight check is a courtesy, not a
// guarantee: a destination can become a directory between the check and the
// rename, and a run interrupted mid-write must not leave a file in somebody
// else's directory either way. A test that reaches past the courtesy is testing
// the guarantee.
//
// THE ONE WINDOW THIS CANNOT CLOSE, NAMED RATHER THAN LEFT TO BE DISCOVERED -
// #20 of the external review, accepted as a note instead of a change. Every
// FAILURE below removes the temporary file. A SIGNAL between os.CreateTemp and
// os.Rename does not: the process ends and a .certdoctor-report-* stays in
// somebody's directory, which is exactly the leftover removeTemporary calls a
// broken promise. The window is one write plus one Sync.
//
// It is left open on purpose. Cleaning up from a signal handler means a handler
// that touches the file system while the main path is doing the same, which is
// its own class of defect - and the review, which raised it, recommends the note
// over the fix for that reason.
func writeAndRename(path string, data []byte) error {
	return writeAndRenameAs(path, data, reportDestination)
}

// writeAndRenameAs is writeAndRename for any kind of file.
func writeAndRenameAs(path string, data []byte, kind destination) error {
	directory := filepath.Dir(path)

	temporary, err := os.CreateTemp(directory, kind.temporary)
	if err != nil {
		return fmt.Errorf("creating a temporary file beside %s: %w", path, err)
	}
	name := temporary.Name()

	if err := finishAs(temporary, data, kind.mode); err != nil {
		return errors.Join(fmt.Errorf("writing %s: %w", path, err), removeTemporary(name))
	}
	if err := os.Rename(name, path); err != nil {
		return errors.Join(fmt.Errorf("moving the finished %s to %s: %w", kind.what, path, err), removeTemporary(name))
	}
	return nil
}

// refuseDevice stops a run that names a device as its destination, and says why.
//
// A DEVICE CANNOT BE REPLACED BY A RENAME, which is the whole mechanism here.
// Asking for one is not unreasonable - "send this nowhere" is an ordinary thing
// to want - so what it deserves is an answer rather than the failure it used to
// produce further in. MEASURED on both systems, 2026-08-03:
//
//	--out /dev/null   creating a temporary file beside /dev/null:
//	                  open /dev/.certdoctor-report-2539093753: permission denied
//	--out NUL         moving the finished report to NUL:
//	                  Cannot create a file when that file already exists
//
// Both are true and neither says what happened. One of them names a directory
// the person never mentioned and the other says a file exists when they were
// trying to create one.
//
// os.Stat answers the same way on both: NUL and CON on Windows come back as
// character devices, and so does /dev/null. A path that does not exist yet is
// the ordinary case and is left alone - the check is only about what is already
// there.
func refuseDevice(path string, kind destination) error {
	existing, err := os.Stat(path)
	if err != nil {
		// A PATH THAT DOES NOT EXIST YET IS THE ORDINARY CASE. This check is only
		// about what is already there.
		return nil
	}
	// A DIRECTORY GETS THE SAME ANSWER AND FOR THE SAME REASON - P3-7. Measured
	// on this machine 2026-08-27, "--out ." said:
	//
	//	moving the finished report to .: rename .\.certdoctor-report-1719771881 .:
	//	Access is denied.
	//
	// Every word of that is true and none of it is the answer. It names a
	// temporary file the person never mentioned, and it says access when the
	// problem is that a directory is not a file - so a reader goes looking at
	// permissions. Naming a directory is an ordinary slip, especially with tab
	// completion, and it deserves a sentence rather than a diagnosis of the
	// wrong thing.
	if existing.IsDir() {
		return fmt.Errorf("%s is a directory rather than a file, so there is no name to write the %s under. %s",
			path, kind.what, kind.forDirectory)
	}
	if existing.Mode()&os.ModeDevice == 0 {
		return nil
	}
	return fmt.Errorf(
		"%s is a device rather than a file, and a %s is written under a temporary name and renamed into place, which cannot be done to a device. %s",
		path, kind.what, kind.forDevice)
}

// removeTemporary takes the half written file away, and says so when it cannot.
//
// The failure to remove used to be discarded. That is this program's one promise
// broken in the quietest way available: the only file certdoctor creates is a
// report at a path a person named, and a leftover .certdoctor-report-* is
// neither. The message named the write that failed and said nothing about what
// was still lying in the directory, so the person who went to look found a file
// nobody had mentioned.
func removeTemporary(name string) error {
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("the temporary file %s could not be removed and is still there: %w", name, err)
	}
	return nil
}

// finish writes the bytes, forces them out and closes the handle.
//
// The sync is deliberate. Without it the rename can land before the contents
// do, which turns a crash into a file that exists, has the right name and is
// empty - the one outcome atomicity was supposed to rule out.
func finish(file *os.File, data []byte) error {
	return finishAs(file, data, reportPermissions)
}

// finishAs is finish with the mode of the kind of file being written.
func finishAs(file *os.File, data []byte, mode os.FileMode) error {
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// maxCertificateFile is how much of a file already at the --save-ca path is
// read to decide whether it is one certificate. A judgement, not a
// measurement: a certificate with a long list of names is tens of kilobytes,
// and a file past this is not one.
const maxCertificateFile = 1 << 20

// Kept is a file --save-ca must not replace, and the words that say whose it
// is.
type Kept struct {
	Path string
	// By finishes the sentence "<path> is also ...", as in "the file
	// NODE_EXTRA_CA_CERTS names".
	By string
	// AsWritten says the path is not on this machine, so it is compared as
	// written and never looked at - asking about a UNC path is a connection to
	// a host nobody named.
	AsWritten bool
}

// CertificateDestination refuses a path --save-ca must not write to. It is
// asked before the first connection of a run, and again just before the
// write - ADR166, decision 3 of the owner.
//
// THE ONLY FILE IT REPLACES IS ONE THAT IS ITSELF ONE PEM CERTIFICATE, such as
// the file an earlier run saved. A trust store named by mistake holds every
// certificate somebody trusts, and one certificate written over it would take
// them all away. A file in keep - a store this run read, the report --out
// names, a file an L0 variable names - is refused even when it holds one
// certificate, because something else on this machine reads it.
func CertificateDestination(path string, keep []Kept) error {
	if err := refuseDevice(path, certificateDestination); err != nil {
		return err
	}
	for _, k := range keep {
		if samePath(path, k) {
			return fmt.Errorf("%s is also %s, and --save-ca does not write over a file something else reads. "+
				"Name a new file for the certificate", path, k.By)
		}
	}
	return holdsOneCertificate(path)
}

// WriteCertificate puts one PEM certificate at path, atomically, after asking
// CertificateDestination again: the file may have changed while the run was
// asking the stores.
func WriteCertificate(path string, data []byte, keep []Kept) error {
	if err := CertificateDestination(path, keep); err != nil {
		return err
	}
	return writeAndRenameAs(path, data, certificateDestination)
}

// holdsOneCertificate answers nil for a path with nothing at it, and for a file
// that is one PEM certificate and nothing else.
func holdsOneCertificate(path string) error {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s is already there and could not be read to check what it holds: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxCertificateFile+1))
	if err != nil {
		return fmt.Errorf("%s is already there and could not be read to check what it holds: %w", path, err)
	}
	if len(content) <= maxCertificateFile && isOneCertificate(content) {
		return nil
	}
	return fmt.Errorf("%s is already there and is not one PEM certificate, and --save-ca replaces only a file that "+
		"is - a trust store named by mistake would lose every certificate in it. Name a new file for the certificate",
		path)
}

// isOneCertificate reports whether content is one PEM block of type
// CERTIFICATE with nothing but white space around it. pem.Decode skips
// whatever comes before a block, so the start is checked on its own - and a
// block it cannot read counts as something to skip, so a file with a damaged
// certificate and a whole one after it is told apart by its two beginnings.
func isOneCertificate(content []byte) bool {
	trimmed := bytes.TrimSpace(content)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(trimmed, []byte("-----BEGIN")) != 1 {
		return false
	}
	block, rest := pem.Decode(trimmed)
	return block != nil && block.Type == "CERTIFICATE" && len(block.Headers) == 0 &&
		len(bytes.TrimSpace(rest)) == 0
}

// samePath reports whether path and a kept file are one file: the same text
// once cleaned, or - for two files on this machine that both exist - the same
// file as the system sees it, through a link or another spelling.
func samePath(path string, k Kept) bool {
	if k.Path == "" {
		return false
	}
	if sameText(path, k.Path) {
		return true
	}
	if k.AsWritten {
		return false
	}
	this, err := os.Stat(path)
	if err != nil {
		return false
	}
	other, err := os.Stat(k.Path)
	return err == nil && os.SameFile(this, other)
}

// sameText compares two paths as written, ignoring case where this system's
// own file systems do by default.
func sameText(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
