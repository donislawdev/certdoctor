package carrier

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file judges a Conda whose ssl_verify says truststore: it asks the
// platform, with its own list beside - the module pip uses, whose rules ADR112
// has. Measured by S48 on Linux and on Windows.

// onTruststore judges what the platform and the list beside it make of the
// chain. The list is the one a variable of requests names, or Conda's own.
func (m machine) onTruststore(store *report.TrustStore, in install, d decision) {
	store.Variant = report.CondaTruststore
	store.SelectedBy = append(store.SelectedBy, d.truststore)
	beside := in.list
	if d.list != "" {
		beside, store.SelectedBy = d.list, append(store.SelectedBy, d.by)
	}
	if m.platform == "darwin" {
		store.NotAssessed = "its settings make conda ask macOS through truststore, which this program does not read, so " +
			"what it makes of the chain is undetermined"
		return
	}
	list, err := probe.ReadText(m.source, beside)
	if err != nil {
		store.NotAssessed = fmt.Sprintf("conda reads %s, which could not be read by this program (%v)", beside, err)
		return
	}
	if m.platform == "windows" {
		m.onWindows(store, beside, []byte(list))
		return
	}
	loaded, why := m.openSSLFile(in)
	if why != "" {
		store.NotAssessed = why
		return
	}
	store.StoreForm = report.StoreFile
	store.StorePath = probe.AsPlatformSpells(m.source, m.resolve, m.platform, beside)
	store.FileEnd = probe.EndOf([]byte(list))
	probe.VerifySelfSignedAnchors(store, []byte(loaded+"\n"+list), m.chain, m.now)
	// A DIRECTORY ADDS SIGNERS AND NEVER TAKES ONE AWAY, so one that is not read
	// here matters only where the files did not close the chain.
	if dir, _ := m.lookup("SSL_CERT_DIR"); dir != "" && !trusted(*store) {
		probe.Undetermined(store, "SSL_CERT_DIR adds a directory of certificates to what conda reads, which this program "+
			"does not follow for conda, and without it the chain is not trusted")
	}
}

func trusted(store report.TrustStore) bool {
	return store.TrustsPresentedChain != nil && *store.TrustsPresentedChain
}

// onWindows judges the list, and hands the row to this account's store when the
// list does not close the chain: truststore asks Windows first and the list
// after, so either one is enough - ADR112 part 5, measured by S28 for pip and by
// S48 for Conda.
func (m machine) onWindows(store *report.TrustStore, beside string, list []byte) {
	roots := probe.AuthoritiesOnly(list)
	probe.VerifySelfSignedAnchors(store, roots, m.chain, m.now)
	switch {
	case trusted(*store):
		store.StoreForm, store.StorePath = report.StoreFile, beside
		store.FileEnd = probe.EndOf(list)
	case store.TrustsPresentedChain != nil || !probe.EndsAChain(roots):
		store.StoreForm = report.StoreSystem
		probe.Undetermined(store, "its own list does not close the chain, and conda then takes the answer of Windows, "+
			"which judges by system-store CurrentUser")
		store.DefersTo = &report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: report.InstanceCurrentUser}
	}
}

// openSSLFile is what the OpenSSL of this Conda loads by default, off Windows:
// the file SSL_CERT_FILE names, or the one built into it, under the installation
// - measured by S48.
//
// WHEN NEITHER IS THERE truststore LOOKS FOR THE DISTRIBUTION'S FILE, by a list of
// its own - _openssl.py of truststore 0.10.4, read 2026-10-27. An installation
// without its own file was not measured, so that is a sentence.
func (m machine) openSSLFile(in install) (string, string) {
	path := filepath.Join(in.root, m.condaOpenSSL(), "cert.pem")
	if named, _ := m.lookup("SSL_CERT_FILE"); named != "" {
		if !probe.NamesOnePlace(named, m.platform) {
			return "", fmt.Sprintf("SSL_CERT_FILE is %q, which depends on the directory conda is started in", named)
		}
		path = named
	}
	text, err := probe.ReadText(m.source, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", path + ", which conda's OpenSSL loads, is not there, and which list conda takes instead is not known here"
	case err != nil:
		return "", fmt.Sprintf("conda's OpenSSL loads %s, which could not be read by this program (%v)", path, err)
	}
	return text, ""
}
