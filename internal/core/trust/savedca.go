package trust

import (
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// SaveAuthority is --save-ca: it writes one certificate to the file the person
// named and answers the absolute path it is now at - ADR166, decided by the
// owner 2026-12-14.
//
// THE CERTIFICATE IS ONE A STORE ON THIS MACHINE ALREADY TRUSTS, NEVER ONE OFF
// THE WIRE - report.Anchor says why. from names that store for the person
// reading the entry point's line about the file, and avoid lists the files the
// stores in this report read: one of them named by mistake would lose every
// certificate it held, so the port refuses to write over any of them.
//
// IT IS A PORT BECAUSE THE FILE EXISTS ONLY AFTER THE STORES HAVE BEEN ASKED.
// The commands that name it are written in this layer, and a command may name
// the file only once the write has succeeded.
type SaveAuthority func(authority report.Anchor, from string, avoid []string) (string, error)

// aliasNameLength caps the part of an alias taken from the common name, so a
// long name keeps keytool -list readable. A judgement, not a measurement.
const aliasNameLength = 40

// AliasOf is the name a keytool command gives the saved certificate in a
// keystore - ADR166, decided by the owner: the authority's common name in
// lower-case letters, digits and hyphens, then a hyphen and the first eight
// characters of its SHA-256 fingerprint, as in mitmproxy-3f2a1b9c.
//
// THE NAME IS FOR THE PERSON AND THE FINGERPRINT FOR THE STORE. keytool -list
// shows aliases, so a name somebody recognises is worth keeping, and a renewed
// authority keeps its name and changes its key - the eight characters keep the
// two apart in one keystore.
//
// A NAME WITH NOTHING LEFT AFTER THE RULE - no common name, or one written
// wholly outside ASCII - becomes "authority". Every character the rule keeps is
// one no shell this program writes for treats as special, so the alias needs no
// refusal of its own.
func AliasOf(commonName, fingerprint string) string {
	var name strings.Builder
	gap := false
	for _, r := range strings.ToLower(commonName) {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			gap = true
			continue
		}
		hyphen := gap && name.Len() > 0
		if hyphen && name.Len()+2 > aliasNameLength || name.Len()+1 > aliasNameLength {
			break
		}
		if hyphen {
			name.WriteByte('-')
		}
		gap = false
		name.WriteRune(r)
	}
	if name.Len() == 0 {
		name.WriteString("authority")
	}
	if len(fingerprint) > 8 {
		fingerprint = fingerprint[:8]
	}
	return name.String() + "-" + fingerprint
}

// Quotable reports whether a path can stand in the commands this layer writes
// for a platform. The entry point asks it of a --save-ca path before the first
// connection, so a file that gets saved never meets a command unable to name
// it.
func Quotable(platform, path string) bool {
	_, ok := Quoted(platform, path)
	return ok
}

// Quoted is a path as a shell of the platform reads it as one word, and false
// for one that no line of ours can carry safely. It is the rule every command
// of the report is written by, for the one other line this program hands a
// person: the one that adds it to an assistant app (ADR195).
func Quoted(platform, path string) (string, bool) { return quoteFor(platform, path) }

// WindowsUnquotable is the characters Quotable refuses on Windows, for the
// entry point to name in its refusal.
const WindowsUnquotable = windowsMetacharacters

// Sentences for --save-ca writing nothing. Each says why, because a file that
// did not appear is otherwise indistinguishable from one written somewhere else.
// UnsavedPrefix opens every one of them, so the entry point can find the note
// and say it on standard error as well.
const (
	UnsavedPrefix    = "--save-ca wrote no file: "
	unsavedPlaintext = UnsavedPrefix + "the target does not use TLS, so no store judged any certificate"
	unsavedNoChain   = UnsavedPrefix + "no certificate from the server reached this program, so no store judged any certificate"
	unsavedBroken    = UnsavedPrefix + "this layer could not finish asking the stores"
	unsavedNoTrust   = UnsavedPrefix + "no store on this machine was found to trust this chain, and this program saves only a " +
		"certificate a store here already accepts, never one the server sent"
)

// unsaved is the note a run with --save-ca carries when no file was written,
// and nil when the switch was not given.
func (in Input) unsaved(why string) []report.Note {
	if in.SaveAuthority == nil {
		return nil
	}
	return []report.Note{{Kind: report.NoteSkipped, Detail: why}}
}

// saveAuthority writes the anchor --save-ca asked for and returns the machine
// the commands are written for: with the file's path when the write succeeded,
// unchanged otherwise, and the note saying why nothing was written.
//
// IT RUNS AFTER EVERY ROW IS IN AND BEFORE ANY COMMAND IS WRITTEN - ADR166. The
// choice needs every row, and a command may name the file only once it exists.
func (in Input) saveAuthority(rows []row) (Machine, []report.Note) {
	if in.SaveAuthority == nil {
		return in.Machine, nil
	}
	authority, from, found := authorityToSave(rows)
	if !found {
		return in.Machine, in.unsaved(unsavedNoTrust)
	}
	path, err := in.SaveAuthority(authority, from, filesRead(rows, in.Machine))
	if err != nil {
		return in.Machine, in.unsaved(UnsavedPrefix + err.Error())
	}
	m := in.Machine
	m.Certificate = path
	m.Authority = &authority
	return m, nil
}

// authorityToSave picks the certificate --save-ca writes, and names the store
// it came from.
//
// A SELF-SIGNED CERTIFICATE FIRST, THEN THE PLATFORM'S OWN STORE, then report
// order - ADR166. Only a self-signed certificate ends a chain for every runtime
// here (node takes no other), and the platform's store is the one a company's
// policy reaches, so its root is the one the other stores most often lack. Two
// stores ending the chain at different certificates - a cross-signed authority
// - do not stop the choice: each certificate closes the chain in the store that
// holds it.
func authorityToSave(rows []row) (report.Anchor, string, bool) {
	best, rank := -1, 0
	for i, r := range rows {
		anchor := r.store.TrustedAnchor()
		if anchor == nil || !anchor.Complete() {
			continue
		}
		this := 0
		if !anchor.SelfSigned {
			this += 2
		}
		if r.store.Runtime != report.RuntimeSystemStore {
			this++
		}
		if best < 0 || this < rank {
			best, rank = i, this
		}
	}
	if best < 0 {
		return report.Anchor{}, "", false
	}
	return *rows[best].store.TrustedAnchor(), storeName(rows[best].store), true
}

// storeName is how the entry point's line names the store a certificate came
// from: the runtime, and the instance where there is one.
func storeName(store report.TrustStore) string {
	if store.Instance == "" {
		return store.Runtime
	}
	return store.Runtime + " " + store.Instance
}

// filesRead lists every file a store in this report reads, for the port to
// refuse to write over - SaveAuthority says why.
//
// A DISTRIBUTION'S BUNDLE IS NOT ONE OF THEM. Its path is inside the
// distribution, and read on this machine it would name another file - ADR179.
func filesRead(rows []row, m Machine) []string {
	files := []string{}
	for _, r := range rows {
		if r.store.StoreForm == report.StoreFile && r.store.StorePath != "" && r.store.Runtime != report.RuntimeWSL {
			files = append(files, r.store.StorePath)
		}
	}
	if m.NodeExtraCACerts != "" {
		files = append(files, m.NodeExtraCACerts)
	}
	return files
}
