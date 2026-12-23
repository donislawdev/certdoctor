//go:build cgo

package main

import (
	"io"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"

	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
)

// THIS FILE IS ON THE FILE GUARD'S fileReadAllowlist, AND IT IS A FILE OF ITS
// OWN FOR THAT REASON. The entry excuses reading back the one file the window
// keeps its settings in, in the folder the system gives it. The path is the
// window's own - never one from a report, an address or somebody's
// configuration.

// settingsFile is the file the settings are kept in (ADR187). It is written by
// the program's one writer of files, whole or not at all, and never by the
// window itself.
type settingsFile struct{ path string }

// settingsFileOf is the settings file of the program a: beside the
// preferences the toolkit keeps for it.
func settingsFileOf(a fyne.App) settingsFile {
	return settingsFile{filepath.Join(filepath.FromSlash(a.Storage().RootURI().Path()), settings.File)}
}

func (f settingsFile) Path() string { return f.path }

// Read is what the file holds, and of a file too long to be settings only
// enough to tell.
func (f settingsFile) Read() ([]byte, error) {
	file, err := os.Open(f.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }() // read only, so closing it loses nothing
	return io.ReadAll(io.LimitReader(file, settings.MaxFile+1))
}

func (f settingsFile) Write(data []byte) error { return output.WriteSettings(f.path, data) }
