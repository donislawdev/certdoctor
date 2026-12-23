// Package carrier writes L5's rows for the command line programs that carry a
// Python and a list of certificate authorities of their own - the Azure CLI, the
// Google Cloud CLI, Conda and the AWS CLI - ADR183, decided by the owner
// 2026-12-23.
//
// NOTHING IS STARTED. Which list each of them reads is decided by files and
// variables this program can read itself, and starting one would cost seconds,
// write its caches and logs into the home directory, and for some of them send
// usage reports - a connection nobody asked this program for, inviolable rule 16.
//
// MEASURED WITH PROBE S48 on 2026-12-23, the real programs asking a server only
// the setting under test could make them trust: the Azure CLI 2.94.1 in
// Microsoft's image, from its package for Debian and on Windows Server 2025, the
// Google Cloud CLI, Conda from conda-forge and from Anaconda, and the AWS CLI
// 2.44.7. Every answer came out as this package reads them.
package carrier

import (
	"context"
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// Environment is what the entry point knows about the machine these programs
// run on. This package touches no environment of its own.
type Environment struct {
	Platform  string
	Variables []string
}

// Disk is how this package reads the files of this machine. It opens nothing of
// its own.
type Disk struct {
	Source  file.Source
	Resolve file.Resolve
	// Files lists the files of one directory, which Conda's settings need: it
	// reads every file of a directory called condarc.d. Directories lists the
	// directories of one, for an installation that names a release nowhere else -
	// urllib3In.
	Files, Directories file.List
}

// machine is one run of the probe: the ways it reads this machine and the chain
// it judges.
type machine struct {
	source   file.Source
	resolve  file.Resolve
	files    file.List
	dirs     file.List
	platform string
	lookup   func(string) (string, bool)
	// home is the home directory of the account, empty when it is not known.
	home  string
	chain [][]byte
	now   time.Time
}

// Probe builds the L5 probe for the four of them.
func Probe(disk Disk, pathDirs []string, env Environment,
	now func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return func(_ context.Context, chain [][]byte) ([]report.TrustStore, error) {
		lookup := probe.VariablesLookup(env.Variables, env.Platform)
		m := machine{source: disk.Source, resolve: disk.Resolve, files: disk.Files, dirs: disk.Directories,
			platform: env.Platform, lookup: lookup, home: probe.AccountHome(lookup, env.Platform), chain: chain, now: now()}
		var stores []report.TrustStore
		for _, f := range families {
			stores = append(stores, m.rowsOf(f, pathDirs)...)
		}
		return stores, nil
	}
}

// family is one of the programs: what it is called on PATH, how it is found on
// disk, what its settings decide and by which rule it judges.
type family struct {
	runtime       string
	unix, windows []string
	place         func(m machine, path string) install
	decide        func(m machine, in install) decision
	judge         func(in install) rule
}

// families are in the order the report names them.
var families = []family{
	{runtime: report.RuntimeAzureCLI, unix: []string{"az"}, windows: []string{"az.cmd", "az.bat"},
		place: machine.placeAzure, decide: machine.decideAzure, judge: ruleOfRequests},
	{runtime: report.RuntimeGcloud, unix: []string{"gcloud"}, windows: []string{"gcloud.cmd"},
		place: machine.placeGcloud, decide: machine.decideGcloud, judge: ruleOfRequests},
	{runtime: report.RuntimeConda, unix: []string{"conda"}, windows: []string{"conda.bat", "conda.exe"},
		place: machine.placeConda, decide: machine.decideConda, judge: ruleOfRequests},
	{runtime: report.RuntimeAWSCLI, unix: []string{"aws"}, windows: []string{"aws.exe", "aws.cmd"},
		place: machine.placeAWS, decide: machine.decideAWS, judge: func(install) rule { return selfSignedOnly }},
}

// install is one of the programs as it stands on disk.
type install struct {
	// root is the directory it is installed in, which tells two launchers of one
	// installation from two installations, and list the file of authorities it
	// carries.
	root, list string
	// python and urllib3 are the releases it runs on, zero when not known.
	python, urllib3 release
	// why says what could not be found out, and is empty when list is known.
	why string
}

// decision is what the settings of one program come to. With nothing set it is
// empty, and the program uses its own list.
type decision struct {
	// off is the setting that switches the check off, and offAs what it holds.
	off   *report.VerificationOff
	offAs string
	// list is the file a setting names in place of the program's own list, by
	// the name of that setting, and in the file that holds it when it is not a
	// variable.
	list, by, in string
	// truststore is the setting that makes the program ask the platform, which
	// Conda alone has.
	truststore string
	// why says why the settings could not be followed.
	why string
}

// rowsOf is a row for every installation of one program PATH reaches, under the
// launcher PATH reaches first - Conda puts three of them there on Windows.
func (m machine) rowsOf(f family, pathDirs []string) []report.TrustStore {
	names := f.unix
	if m.platform == "windows" {
		names = f.windows
	}
	var rows []report.TrustStore
	seen := map[string]bool{}
	for _, path := range probe.Binaries(m.source, m.resolve, pathDirs, names...) {
		in := f.place(m, path)
		key := "\x00" + probe.IdentityKey(m.resolve, path)
		if in.root != "" {
			key = probe.IdentityKey(m.resolve, in.root)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, m.row(f, path, in))
	}
	return rows
}

// row writes what one installation makes of the chain.
//
// IT NAMES A FILE ONLY WHEN IT JUDGED THAT FILE. A program that checks nothing,
// or whose settings could not be followed, has no list a person should be sent
// to.
func (m machine) row(f family, path string, in install) report.TrustStore {
	store := report.TrustStore{Runtime: f.runtime, Instance: path, SelectedBy: []string{"PATH"},
		StoreForm: report.StoreBuiltin}
	d := decision{why: in.why}
	if d.why == "" {
		d = f.decide(m, in)
	}
	switch {
	case d.why != "":
		store.NotAssessed = d.why
	case d.off != nil:
		store.VerificationOff = d.off
		store.NotAssessed = d.off.Setting + " is " + d.offAs + inFile(d.off.File) + ", so " + f.runtime +
			" accepts whatever certificate a server sends and no store decides anything"
	case d.truststore != "":
		m.onTruststore(&store, in, d)
	default:
		m.onList(&store, f.judge(in), in, d)
	}
	return store
}

// inFile is " in <file>", or nothing for a variable.
func inFile(path string) string {
	if path == "" {
		return ""
	}
	return " in " + path
}

// onList judges the one file this program takes authorities from: the one a
// setting names, or its own. One replaces the other - requests hands urllib3 the
// named path in place of its own, and so do botocore and gcloud - measured by
// S48 in both directions.
func (m machine) onList(store *report.TrustStore, by rule, in install, d decision) {
	path, said := in.list, "its own list "+in.list
	if d.list != "" {
		path, said = d.list, d.list+", which "+d.by+inFile(d.in)+" names,"
		store.SelectedBy = append(store.SelectedBy, d.by)
	}
	list, err := probe.ReadText(m.source, path)
	if err != nil {
		store.NotAssessed = fmt.Sprintf("%s could not be read by this program (%v)", said, err)
		return
	}
	store.StoreForm = report.StoreFile
	store.StorePath = probe.AsPlatformSpells(m.source, m.resolve, m.platform, path)
	store.FileEnd = probe.EndOf([]byte(list))
	if probe.RefusesForEmptyList(store, []byte(list), m.chain, said) {
		return
	}
	m.judge(store, by, []byte(list))
}
