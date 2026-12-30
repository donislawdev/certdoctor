// Package consent keeps what a person allows AI assistants to do, in one small
// file in their home folder (ADR195). The rules of what may be in it are in
// internal/assistants. Here is where it is, how it is read and changed, and
// which folder of the disk may be opened to assistants.
//
// THIS FILE IS ON THE FILE GUARD'S fileReadAllowlist, and the paths it reads are
// two: the file of the permission, which the program names itself, and the
// folder a person typed in a command. Neither comes from an assistant or from
// somebody's configuration.
package consent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
)

// attempts is how many times the file is asked for, and pause how long is
// waited between them, before a failure counts. Another program - a scanner, a
// backup, a second certdoctor - may hold it for a moment, and on Windows a file
// that is held cannot be replaced either.
const (
	attempts = 4
	pause    = 50 * time.Millisecond
)

// Store is the file of one account.
type Store struct {
	path   string
	write  func(path string, data []byte) error
	remote func(path string) bool
}

// errNoHome is an account with no home folder, such as the user of a container.
var errNoHome = errors.New("this account has no home folder to keep the permission in. " +
	"Set HOME, or USERPROFILE on Windows, to a folder of yours and try again")

// Open is the store of the person running this program. write puts the file in
// place whole or not at all, and remote says whether a path leaves this
// machine.
func Open(write func(path string, data []byte) error, remote func(path string) bool) (Store, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return Store{}, errNoHome
	}
	return At(filepath.Join(home, assistants.FolderName, assistants.FileName), write, remote), nil
}

// At is the store in a named file.
func At(path string, write func(path string, data []byte) error, remote func(path string) bool) Store {
	return Store{path: path, write: write, remote: remote}
}

// Path is where the file is, whether it exists or not.
func (s Store) Path() string { return s.path }

// Load reads what is allowed. A file that is not there allows nothing and is no
// error. With an error, nothing is allowed either.
func (s Store) Load() (assistants.Permission, error) {
	var content []byte
	err := again(func() (err error) {
		if content, err = s.read(); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	switch {
	case err != nil:
		return assistants.Permission{}, s.unusable(errors.New("it cannot be read"))
	case content == nil:
		return assistants.Permission{}, nil
	}
	// Read once: the file is replaced whole, so what is wrong in it now is as
	// wrong in a moment, and the window asks from the thread it draws on.
	p, err := assistants.Parse(content)
	if err != nil {
		return assistants.Permission{}, s.unusable(err)
	}
	return p, nil
}

// again asks until there is no error, for a few times.
func again(ask func() error) error {
	err := ask()
	for range attempts - 1 {
		if err == nil {
			break
		}
		time.Sleep(pause)
		err = ask()
	}
	return err
}

// read is the content of the file, and of one too long to be ours only enough
// to tell. Anything but a regular file is refused before it is read: a pipe
// nobody writes to would hold the server for ever.
func (s Store) read() ([]byte, error) {
	info, err := os.Stat(s.path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	file, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }() // read only, so closing it loses nothing
	return io.ReadAll(io.LimitReader(file, assistants.MaxFile+1))
}

// unusable is a file that is there and cannot be relied on. Everything is off
// while it stands.
func (s Store) unusable(why error) error {
	return fmt.Errorf("%s cannot be used, because %w. Assistants are allowed nothing until the permission is given again", s.path, why)
}

// Change hands what is allowed to edit and writes what edit answers. edit is
// also given why the file could not be used, when it could not, and an error it
// answers with changes nothing.
//
// THERE IS NO LOCK BETWEEN TWO CHANGES, on purpose. A person changes this from
// one place at a time, the file is replaced whole, and what was written is what
// the command then prints - so of two changes in the same instant one is lost
// and is seen to be. A lock file left behind by a crash would stop every change
// after it, "deny" among them, which is the one that must always work.
func (s Store) Change(edit func(p assistants.Permission, unusable error) (assistants.Permission, error)) (assistants.Permission, error) {
	p, err := edit(s.Load())
	if err != nil {
		return assistants.Permission{}, err
	}
	content, err := p.Written()
	if err != nil {
		return assistants.Permission{}, fmt.Errorf("the permission was not changed, because %w", err)
	}
	if err := again(func() error { return s.write(s.path, content) }); err != nil {
		return assistants.Permission{}, fmt.Errorf("the permission was not changed, because %s could not be written. "+
			"Check that you can write to that folder, then try again. The system says: %w", s.path, err)
	}
	return p, nil
}

// Folder is the full path of a folder a person wants to open to assistants, or
// why it is not one to give.
//
// Refused: a folder on another computer, one that is not there, and every folder
// that holds the person's whole home - the home itself, the folder of all users,
// the root of the disk - or the file with the permission. What an assistant
// reads can carry instructions somebody else wrote, and the folder is the wall
// between those and everything else on the disk.
func (s Store) Folder(named string) (string, error) {
	refused := func(folder, why string) (string, error) {
		return "", fmt.Errorf("%s cannot be opened to assistants, because %s. Name a folder made for reports, such as cert-reports in your documents", folder, why)
	}
	full, err := filepath.Abs(named)
	if err != nil || named == "" {
		return refused("this folder", "its full path cannot be worked out")
	}
	// The full path as well as the name: a short name typed in a folder of
	// another computer is there too.
	if s.remote(named) || s.remote(full) {
		return refused(named, "it is on another computer and assistants work only with a folder of this one")
	}
	info, err := os.Stat(full)
	switch {
	case err != nil:
		return refused(full, "there is no folder at that path")
	case !info.IsDir():
		return refused(full, "it is a file")
	case filepath.Dir(full) == full:
		return refused(full, "it is a whole disk")
	}
	if home, err := os.UserHomeDir(); err == nil && holds(full, info, home) {
		return refused(full, "it holds your whole home folder")
	}
	if holds(full, info, filepath.Dir(s.path)) {
		return refused(full, "it holds the file with these permissions")
	}
	return full, nil
}

// mostNames is how many entries of a folder are looked at. It is a folder made
// for reports, and one with more is named in part rather than read for minutes.
const mostNames = 5000

// Names are the files in the folder open to assistants, in order. A folder, a
// link and anything else that is not an ordinary file is left out.
func (s Store) Names(folder string) ([]string, error) {
	full, err := s.Folder(folder)
	if err != nil {
		return nil, err
	}
	dir, err := os.Open(full)
	if err != nil {
		return nil, errors.New("the folder open to assistants cannot be read")
	}
	defer func() { _ = dir.Close() }() // read only, so closing it loses nothing
	entries, err := dir.ReadDir(mostNames)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New("the folder open to assistants cannot be read")
	}
	var names []string
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// Place is the full path of a file in the folder open to assistants, and whether
// nothing is there yet. What is there has to be an ordinary file: a link would
// lead out of the folder, which is the one thing it is there to prevent.
//
// A name that is more than a name is refused here as well as where assistants
// are answered, because this is where it meets the disk.
func (s Store) Place(folder, name string) (path string, vacant bool, err error) {
	full, err := s.Folder(folder)
	if err != nil {
		return "", false, err
	}
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return "", false, errors.New("the name of the file is not a plain name")
	}
	path = filepath.Join(full, name)
	switch info, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
		return path, true, nil
	case err != nil:
		return "", false, fmt.Errorf("%s cannot be looked at", name)
	case !info.Mode().IsRegular():
		return "", false, fmt.Errorf("%s is a folder or a link and not an ordinary file", name)
	}
	return path, false, nil
}

// holds reports whether folder, described by info, is path or one of the folders
// above it. Asked of the system, folder by folder, so another spelling of a
// name, a link and a junction all give the same answer.
//
// Then whether the way to path can be walked from inside folder too. macOS has
// the disk with everybody's files at /System/Volumes/Data as well as at /, and
// says the two are different folders, although Users is one and the same in
// both (measured on macOS 27.2.1 on 2026-12-22 in TestingFilesGenerator, where
// opening the first gave an assistant the whole disk).
func holds(folder string, info os.FileInfo, path string) bool {
	if followed, err := filepath.EvalSymlinks(path); err == nil {
		path = followed
	}
	if at, err := os.Stat(path); err == nil {
		inside, err := os.Stat(filepath.Join(folder, strings.TrimPrefix(path, filepath.VolumeName(path))))
		if err == nil && os.SameFile(at, inside) {
			return true
		}
	}
	for {
		if at, err := os.Stat(path); err == nil && os.SameFile(at, info) {
			return true
		}
		up := filepath.Dir(path)
		if up == path {
			return false
		}
		path = up
	}
}
