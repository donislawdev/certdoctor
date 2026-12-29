// Package assistants is what a person allows AI assistants to do with this
// program, and what they paste into an assistant app so it can start it
// (ADR195).
//
// The rules are here and the disk is not: internal/adapter/consent reads and
// writes the one small file they are kept in. The command line changes them, and
// the server for assistants (internal/mcp) only reads them, at every call, and
// has nothing that could change them - so an assistant cannot allow itself
// anything.
//
// Off is the answer to every doubt: no file, a file of another shape, a version
// this build does not know. A switch that came on because a file was damaged
// would be the one failure this package exists to rule out.
package assistants

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
)

const (
	// FolderName and FileName are where the permission is kept, in the home
	// folder of the account.
	//
	// THE HOME FOLDER RATHER THAN THE ONE A SYSTEM KEEPS SETTINGS IN, because
	// Claude Desktop on Windows is a packaged app: what a program it starts
	// writes or reads below AppData is a private copy of its own, so the
	// permission a person gave in a terminal would not be the one the server
	// reads (measured 2026-12-22 in TestingFilesGenerator).
	FolderName = ".certdoctor"
	FileName   = "assistants.json"

	// MaxFile is the largest file read. What is written is a few hundred bytes.
	MaxFile = 64 << 10

	// schemaVersion is the shape of the file. A file of any other is not used.
	schemaVersion = 1
)

// Permission is what a person allows. The zero value allows nothing.
type Permission struct {
	// Read lets an assistant ask what this program knows, decode a certificate
	// or a token it was given, and read the reports made for it.
	Read bool
	// Diagnose lets it run diagnoses as well, which connect to the address the
	// assistant names. Never on without Read.
	Diagnose bool
	// Hosts are the only hosts a diagnosis may be about, as ReadPattern writes
	// them. Empty means any.
	Hosts []string
	// Redact has every diagnosis mask host names and the account name, as
	// --redact does.
	Redact bool
	// Folder is the one folder on the disk an assistant can save files to and
	// open reports from, as a full path. Empty means none.
	Folder string
}

// Reading is p with reading turned on, or with everything taken back. The list
// of hosts and the masking stay: they only ever narrow what is allowed, and a
// person who allows diagnoses again later would not notice that they are gone.
func (p Permission) Reading(on bool) Permission {
	if p.Read = on; !on {
		p.Diagnose, p.Folder = false, ""
	}
	return p
}

// Diagnosing is p with diagnoses turned on or off. A report nobody may read is
// of no use, so turning them on turns reading on.
func (p Permission) Diagnosing(on bool) Permission {
	p.Diagnose = on
	p.Read = p.Read || on
	return p
}

// Saving is p with folder as the one folder open to assistants, or with none
// when it is empty.
func (p Permission) Saving(folder string) Permission {
	p.Folder = folder
	p.Read = p.Read || folder != ""
	return p
}

// document is the file as it is written.
type document struct {
	Schema   int      `json:"schema"`
	Read     bool     `json:"read"`
	Diagnose bool     `json:"diagnose"`
	Hosts    []string `json:"hosts"`
	Redact   bool     `json:"redact"`
	Folder   string   `json:"folder"`
}

// Why a file is not used, each as the end of "it cannot be used, because".
var (
	errNotOurs = errors.New("it is not a file this program writes")
	errHosts   = errors.New("it names a host this program cannot read")
	errFull    = fmt.Errorf("there would be more than %d hosts on the list. Use a pattern such as *.example.com for a whole domain", MaxHosts)
)

// Parse reads the content of the file, or says why it does not count.
//
// Strict in every direction - a key twice, a key this build does not know, a
// "yes" where true belongs, a host written another way than this program writes
// it - because each of them is somebody meaning something this program would
// have to guess.
func Parse(content []byte) (Permission, error) {
	var d document
	if len(content) > MaxFile || json.Unmarshal(content, &d, json.RejectUnknownMembers(true)) != nil {
		return Permission{}, errNotOurs
	}
	if d.Schema != schemaVersion {
		return Permission{}, fmt.Errorf("it is written for version %d of these settings and this program knows version %d", d.Schema, schemaVersion)
	}
	if len(d.Hosts) > MaxHosts {
		return Permission{}, errFull
	}
	for _, h := range d.Hosts {
		if read, err := ReadPattern(h); err != nil || read != h {
			return Permission{}, errHosts
		}
	}
	p := Permission{Read: d.Read, Diagnose: d.Read && d.Diagnose, Redact: d.Redact, Folder: d.Folder}
	if len(d.Hosts) > 0 {
		p.Hosts = d.Hosts
	}
	return p, nil
}

// Written is a permission as the file holds it.
func (p Permission) Written() ([]byte, error) {
	if len(p.Hosts) > MaxHosts {
		return nil, errFull
	}
	d := document{Schema: schemaVersion, Read: p.Read, Diagnose: p.Read && p.Diagnose, Hosts: slices.Clone(p.Hosts), Redact: p.Redact, Folder: p.Folder}
	if d.Hosts == nil {
		d.Hosts = []string{}
	}
	content, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("the name of the folder cannot be written down: %w", err)
	}
	if content = append(content, '\n'); len(content) > MaxFile {
		// It would be written and then refused by every reading of it, which
		// turns everything off.
		return nil, errors.New("the name of the folder is too long to be kept")
	}
	return content, nil
}

// Within reports whether everything given still stands in p: work started under
// a permission goes on only while nothing it rests on was taken back. host is
// what the work is about, empty for work about no host.
func (p Permission) Within(given Permission, host string) bool {
	switch {
	case given.Read && !p.Read, given.Diagnose && !p.Diagnose:
		return false
	case p.Redact && !given.Redact:
		return false
	case host != "" && !p.Allows(host):
		return false
	}
	return true
}
