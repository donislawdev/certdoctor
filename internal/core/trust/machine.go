package trust

import (
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is the only place in the program that builds a remediation command,
// and the remediation guard is what keeps it that way.
//
// WHY ONE PLACE, AND THE REASON IS MEASURED RATHER THAN TIDY. A fix is safe to
// offer only when THREE facts hold together, and each one alone looks sufficient:
//
//  1. the chain the server sent is structurally COMPLETE, or some other store on
//     this machine closed it anyway. Measured on the bench 2026-08-19: a server
//     withholding its intermediate turns every trust row on the machine red, and
//     the fault is the server's - a command there sends somebody to edit a store
//     that is perfectly fine. The second arm arrived with ADR55 for the case
//     that looks identical and is the opposite: a middlebox signing straight
//     from its own root, where another store having closed the chain is proof
//     that an anchor closing it exists.
//  2. this store refused because it holds no signer - never because something
//     expired. Importing a certificate does not move a clock.
//  3. the store is a FILE this program opened and can name. Measured 2026-08-02:
//     Schannel ignores CURL_CA_BUNDLE, so a file-shaped fix aimed at a platform
//     store is a command that does nothing while a person waits for it. The ONE
//     exception is the platform's own store asked directly - ADR103 - whose
//     command names that store by the platform's constant and no file at all.
//
// A second copy of this function would be a second place where two of the three
// could be checked, and the row it produced would look identical. That is the
// shape OBS50 has now taken four times in this tree.
//
// WHAT EVERY COMMAND HERE HAS IN COMMON: IT ADDS. None of them points a runtime
// at a different store. Redirecting a runtime to another file grants the trust
// somebody asked for and silently WITHDRAWS every other trust that runtime had,
// so one broken site is traded for all the working ones - and the person finds
// out days later, somewhere else. Adding to the store already in use cannot do
// that.

// This file is what the commands in fix.go are filled in with: the machine they
// are for, the certificate they name, and whose files a store is among. NO
// COMMAND IS BUILT HERE - the templates and the conditions that gate them stay
// together in fix.go, and the remediation guard keeps them there.

// Machine is the little this generator needs to know about where it is running.
//
// BOTH FIELDS ARE HANDED IN AND NEITHER IS READ HERE, the same rule the probes
// follow: an assessment has to be reproducible from its input, and a core that
// can ask the environment is a core whose output depends on where it ran.
type Machine struct {
	// OS is the platform identifier, because appending bytes to a file is
	// spelled differently on Windows than everywhere else.
	OS string
	// Home is this account's own directory, used for ONE question: is this store
	// shared with every other account. Empty is allowed and answers "assume it
	// is", which is the safe direction - see elevationFor.
	Home string
	// NodeExtraCACerts is the value of NODE_EXTRA_CA_CERTS, because the command
	// for a node row adds to the file it names rather than naming another -
	// nodeFix. Empty is unset.
	NodeExtraCACerts string
	// Certificate is the absolute path --save-ca wrote the authority's
	// certificate to, and empty when nothing was written - ADR166. Only a write
	// that succeeded sets it, so a command never names a file that is not there.
	// The layer sets it, never the entry point: the file exists only after
	// the stores have been asked.
	Certificate string
	// Authority is the certificate written there, nil exactly when Certificate
	// is empty. A keytool command names it in the keystore by AliasOf.
	Authority *report.Anchor
}

// accountCommand and shellCommand open the two commands that set a variable:
// setx keeps it for the account, export for one shell. The window knows them by
// these openings and says when it cannot see what such a command did, so it
// holds copies of the two (internal/guard/window_test.go).
const (
	accountCommand = "setx "
	shellCommand   = "export "
)

// The two things this program cannot know without --save-ca, spelled the same
// way in every command so that a reader meets one vocabulary rather than three.
const (
	// certificatePlaceholder is the CA to import. IT IS NOT ON THE WIRE and
	// never will be: a middlebox does not send its own root, measured on the
	// bench 2026-08-18. It is filled only from a store on this machine that
	// already trusts the chain (ADR166), so without that it stays a named gap
	// rather than an invented path.
	certificatePlaceholder = "<certificate.pem>"
	// aliasPlaceholder is the name the certificate takes inside a Java keystore.
	// Every entry needs one, and a name made up without the certificate would
	// mean nothing to the person whose store it is.
	aliasPlaceholder = "<alias>"
)

// certificate is what a command names as the certificate to import.
func (m Machine) certificate() string {
	if m.Certificate != "" {
		return m.Certificate
	}
	return certificatePlaceholder
}

// alias is what a keytool command names the certificate in the keystore.
func (m Machine) alias() string {
	if m.Authority != nil {
		return AliasOf(m.Authority.CommonName, m.Authority.FingerprintSHA256)
	}
	return aliasPlaceholder
}

// placeholders lists what is still left for a person to fill in a command
// built for m - the alias only where the command has one. Never nil: an empty
// list says the command is ready to paste.
func (m Machine) placeholders(withAlias bool) []string {
	left := []string{}
	if withAlias && m.Authority == nil {
		left = append(left, aliasPlaceholder)
	}
	if m.Certificate == "" {
		left = append(left, certificatePlaceholder)
	}
	return left
}

// keytoolBeside names the keytool belonging to THIS installation rather than
// whichever one a typed command would find.
//
// ADR50 IS THE REASON. Letting PATH pick the tool is naming a favourite, and on
// this machine PATH names one Java install out of six - so a command built that
// way would look right and, on five rows out of six, run the wrong binary
// against the right file.
//
// THE SEPARATOR COMES FROM THE PATH ITSELF rather than from the platform. The
// store path is real, read off this machine, so it already carries whichever
// separator this machine uses - and taking it from there means this function has
// no opinion about the operating system at all.
//
// It relies on one property of the java probe: for that runtime the instance IS
// the installation root. That coupling is named here rather than left to be
// rediscovered, and the java probe has a test that pins it.
func keytoolBeside(store report.TrustStore) string {
	separator := "/"
	if strings.Contains(store.StorePath, `\`) {
		separator = `\`
	}
	return strings.Join([]string{strings.TrimRight(store.Instance, `/\`), "bin", "keytool"}, separator)
}

// elevationFor answers whether an ordinary account can edit this store, and says
// why in one sentence.
//
// THE UNKNOWN CASE ANSWERS "YES, ELEVATED" AND THAT DIRECTION IS THE DECISION.
// Being told a command may need administrator rights when it does not costs a
// moment. Being told it does not when it does costs a failed command, a
// permission error somebody has to interpret, and the suspicion that the tool
// was wrong about everything else too - docs/20 rule 5 exists for the second
// case.
//
// WHAT IT DOES NOT DO, SAID HERE RATHER THAN IMPLIED: it does not read the
// file's permissions. This program never asks the filesystem whether it could
// write somewhere, because the honest way to ask is to try. The question it
// answers instead - is this store inside this account's own files - is a
// different question with the same answer nearly always, and the sentence it
// produces says which question was asked.
func elevationFor(storePath string, m Machine) (bool, string) {
	if m.Home == "" {
		return true, "this program could not establish where this account's own files are, so it assumes the store is shared with every other account"
	}
	if within(storePath, m.Home, m.OS) {
		return false, ""
	}
	return true, "this store is outside this account's own files, so it belongs to every account on the machine"
}

// within reports whether a path lies inside a directory.
//
// IT COMPARES WHOLE SEGMENTS AND THAT IS THE POINT - the same measured trap the
// git and java probes carry a test for. "C:\Users\bobby" begins with
// "C:\Users\bob" as TEXT, so a prefix comparison would hand one account's files
// to another account's name and answer the elevation question backwards.
func within(path, directory, os string) bool {
	if os == "windows" {
		path, directory = strings.ToLower(path), strings.ToLower(directory)
	}
	path, directory = strings.ReplaceAll(path, `\`, "/"), strings.ReplaceAll(directory, `\`, "/")
	directory = strings.TrimRight(directory, "/")
	return path == directory || strings.HasPrefix(path, directory+"/")
}
