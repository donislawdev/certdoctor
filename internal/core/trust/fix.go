package trust

import (
	"fmt"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// fixFor returns the command that would make this store accept this chain, or
// nil when there is nothing honest to say.
//
// NIL IS THE ORDINARY ANSWER. On the owner's machine every row of the matrix is
// green or unassessed, so a run against a public site produces nine rows and no
// commands - which is the correct output and not an empty feature.
func fixFor(store report.TrustStore, chainComplete, closedElsewhere bool, m Machine) (*report.Fix, string) {
	if !chainComplete && !closedElsewhere {
		// THE FAULT IS THE SERVER'S AND NO STORE CAN REPAIR IT. This is the gate
		// the contract cannot check, because whether the chain was complete is a
		// fact about L4 rather than about a store.
		//
		// THE SECOND ARM IS POSITIVE PROOF RATHER THAN A SECOND GUESS - ADR55.
		// closedElsewhere says another store ON THIS MACHINE built a path
		// through this very chain, so an anchor that closes it demonstrably
		// exists and the store that refused can be given it. Measured on the
		// bench 2026-08-19: a middlebox signing leaves straight from its own
		// root presents an incomplete chain for the OPPOSITE reason to a
		// misconfigured server, and adding the certificate is exactly the
		// repair. With only the first arm, the one case a command is for got no
		// command.
		//
		// IT CANNOT LET A COMMAND THROUGH ON no-intermediate.txt, and that is
		// what makes it safe: there no store closes the chain, so this stays
		// shut. The bench checks both directions.
		return nil, ""
	}
	if store.TrustFailure != report.UnknownAuthority {
		return nil, ""
	}
	if fix, why, answered := fixBeforeTheFileGate(store, m); answered {
		return fix, why
	}
	if store.StoreForm != report.StoreFile || store.StorePath == "" {
		return nil, ""
	}

	elevated, why := elevationFor(store.StorePath, m)

	switch store.Runtime {
	case "java":
		return javaFix(store, m, elevated, why)
	case report.RuntimePip:
		return pipFix(store, m, elevated, why)
	case report.RuntimeNpm, report.RuntimeYarn, report.RuntimePnpm:
		return managerFix(store, m, elevated, why)
	case "curl", "git":
		command, withheld := appendPEM(store.StorePath, store.FileEnd, m)
		if withheld != "" {
			return nil, withheld
		}
		return &report.Fix{
			Command:           command,
			Placeholders:      m.placeholders(false),
			RequiresElevation: elevated,
			Elevation:         why,
			Caveat: "whatever maintains this bundle - a package manager, or reinstalling the runtime - rewrites the file " +
				"and removes the certificate again, and this program does not know what maintains it here",
		}, ""
	}
	// A runtime with a probe and no template gets NO command rather than a
	// guessed one. The registry test refuses to let that state ship.
	return nil, ""
}

// fixBeforeTheFileGate answers for the runtimes whose command is not decided by
// a file on this machine, and says whether this row is one of them. The gate
// after it stays shut for every other row without a file, which is the measured
// trap it exists for - ADR103.
func fixBeforeTheFileGate(store report.TrustStore, m Machine) (fix *report.Fix, why string, answered bool) {
	switch {
	case store.Runtime == report.RuntimeSystemStore:
		// On Linux this store IS a file, and the function asks for its path
		// itself - ADR104.
		fix, why = platformStoreFix(store, m)
	case store.Runtime == report.RuntimeWSL:
		// THE FILE IS INSIDE A DISTRIBUTION, so nothing this machine's own paths
		// answer - whose files they are, how they are quoted - is asked of it.
		fix, why = wslFix(store, m)
	case store.Runtime == report.RuntimeNode:
		// Node's list lives in the binary, so its commands name the variable Node
		// reads, never a store - ADR111 part 7.
		fix, why = nodeFix(store, m)
	case store.Runtime == report.RuntimePython:
		// On Windows its list is the platform's stores, which have no path, and on
		// Linux the probe names the file only when Python reads one - ADR112 part 4.
		fix, why = pythonFix(store, m)
	case report.RunsOnNode(store.Runtime) && store.StoreForm != report.StoreFile:
		// A PACKAGE MANAGER ON ITS NODE'S LIST - ADR173 and ADR177. One that
		// points at a row takes that row's command, written there once. One that
		// judged the node's lists itself, because its node checks nothing by
		// default, gets the node's commands: NODE_EXTRA_CA_CERTS and
		// NODE_USE_SYSTEM_CA reach one with no list of its own - measured with
		// probe S43 for npm and S45 for yarn and pnpm.
		if store.DefersTo == nil {
			fix, why = nodeFix(store, m)
		}
	default:
		return nil, "", false
	}
	return fix, why, true
}

// managerFix adds the certificate to the file a package manager reads its list
// from, whole each time it starts - ADR173 and ADR177, measured with probes S43
// and S45: a root in the file its setting named was trusted by every npm, yarn
// and pnpm measured.
//
// A LIST WRITTEN AS ca GETS NO COMMAND. Each certificate in it is the text of
// one entry of a configuration file, and a file appended to it as it is would
// not be read as one. pnpm 12 can have both, and then the file takes it.
func managerFix(store report.TrustStore, m Machine, elevated bool, why string) (*report.Fix, string) {
	if slices.Contains(store.SelectedBy, "ca") && !slices.Contains(store.SelectedBy, "cafile") {
		return nil, inlineListOf(store.Runtime)
	}
	command, withheld := appendPEM(store.StorePath, store.FileEnd, m)
	if withheld != "" {
		return nil, withheld
	}
	return &report.Fix{
		Command:           command,
		Placeholders:      m.placeholders(false),
		RequiresElevation: elevated,
		Elevation:         why,
		Caveat: fmt.Sprintf("%s reads this file each time it starts, so %s commands started afterwards trust the "+
			"certificate, and whatever maintains the file - a script, an installer - may write it again without it",
			store.Runtime, store.Runtime),
	}, ""
}

// inlineListOf is the sentence a package manager's row carries when its list is
// written into its configuration file as ca.
func inlineListOf(manager string) string {
	return "no command is offered for it: " + manager + "'s list is written into this file as the value of ca, a " +
		"certificate to an entry, and a certificate file appended to it as it is would not be read as one"
}

// javaFix is keytool importing into the store this row read, with the keytool
// of that same installation - keytoolBeside says why.
func javaFix(store report.TrustStore, m Machine, elevated bool, why string) (*report.Fix, string) {
	// EVERY PIECE GOES THROUGH THE SAME QUOTING, THE PLACEHOLDERS INCLUDED. A
	// person substitutes their own path into <certificate.pem>, and a space in it
	// is ordinary - ADR59. The angle brackets are a redirection in both shells
	// this command can land in, so they need the quotes even before anybody has
	// substituted anything. A path --save-ca wrote is quoted the same way.
	keytool, keytoolOK := quoteFor(m.OS, keytoolBeside(store))
	storePath, pathOK := quoteFor(m.OS, store.StorePath)
	alias, aliasOK := quoteFor(m.OS, m.alias())
	certificate, certificateOK := quoteFor(m.OS, m.certificate())
	if !keytoolOK || !pathOK || !aliasOK || !certificateOK {
		return nil, unwritablePath
	}
	caveat := "installing a newer build of this runtime brings its own store and does not carry this certificate across"
	if m.OS == "windows" {
		caveat += ", and " + powerShellCall
	}
	return &report.Fix{
		Command: fmt.Sprintf(`%s -importcert -trustcacerts -keystore %s -storepass changeit -alias %s -file %s`,
			keytool, storePath, alias, certificate),
		Placeholders:      m.placeholders(true),
		RequiresElevation: elevated,
		Elevation:         why,
		// The password is the default one this store was just READ with, so it
		// is measured rather than assumed - and it is not a secret.
		Caveat:    caveat,
		AliasFrom: m.Authority,
	}, ""
}

// powerShellCall says where the Windows keytool command can be pasted as it
// stands - ADR114 B14, decided by the owner.
//
// THE COMMAND BEGINS WITH A QUOTED PATH, which the Command Prompt runs and
// PowerShell reads as a string. "If you try to execute the quoted path,
// PowerShell displays the contents of the quoted string instead of running the
// script. The call operator allows you to execute the contents of the string" -
// about_Operators, Call operator, read 2026-10-27 at
// https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_operators
// Measured the same day with this command's shape, -list in place of
// -importcert so nothing was changed: cmd.exe ran keytool, the PowerShell parser
// of 7.6.8 and of 5.1 refused the line with two UnexpectedToken errors, and with
// "& " in front 7.6.8 ran keytool with every argument as written.
//
// A CAVEAT AND NOT A SECOND FORM. A form starting with "& " fails in the Command
// Prompt instead - measured the same day, "& was unexpected at this time" - and
// a form for each shell is a template change the owner did not take, since it
// needs probe S18 measured again in five shells.
const powerShellCall = "the line is for the Command Prompt (cmd.exe) - PowerShell runs it only with & and a space " +
	"put before it"

// platformStoreFix is the command that adds one root to the Windows store this
// row answered for - ADR103, decided by the owner 2026-10-14.
//
// IT ADDS AND NOTHING ELSE, like every command in this file. certutil -addstore
// puts one certificate into the named store and leaves the rest of it alone;
// the -f switch docs/20 once carried is left out, because overwriting an entry
// that is already there is not adding.
//
// SOURCE, inviolable rule 18: certutil, Windows Commands reference, read
// 2026-10-14 at https://learn.microsoft.com/windows-server/administration/windows-commands/certutil
// - "-addstore: Adds a certificate to the store", and "-user accesses a user
// store instead of a machine store". That the machine's Root store needs an
// elevated session and a user's Root store applies to that user context is at
// https://learn.microsoft.com/windows-server/identity/ad-cs/inspect-certificates-manage-certificate-stores
// read the same day.
//
// MEASURED 2026-10-14: certutil -user -addstore read a PEM file and added the
// certificate, found afterwards by its serial number and removed again. It was
// measured on this account's Personal store, which grants no trust, rather
// than on Root - reading the file happens before any store is chosen, which is
// a JUDGEMENT. The confirmation dialog the CurrentUser caveat promises has no
// document behind it, so it was measured by the owner the same day: the same
// command aimed at this account's Root store opened Windows' security warning,
// it was declined, and the store was read afterwards with nothing added.
//
// A ROW THIS PROGRAM DID NOT WRITE GETS NO COMMAND. Only the two instances the
// probe produces are known, and only on Windows - and on Linux only the file the
// probe names. Anything else is a store nobody here knows how to name, and a
// guessed name is the command that does nothing.
func platformStoreFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	if store.StoreForm == report.StoreFile && m.OS == "linux" {
		return distributionBundleFix(store, m)
	}
	if store.StoreForm != report.StoreSystem || m.OS != "windows" {
		return nil, ""
	}
	certificate, ok := quoteFor(m.OS, m.certificate())
	if !ok {
		return nil, unwritablePath
	}
	switch store.Instance {
	case report.InstanceLocalMachine:
		return &report.Fix{
			Command:           "certutil -addstore Root " + certificate,
			Placeholders:      m.placeholders(false),
			RequiresElevation: true,
			Elevation:         "the LocalMachine store is read by every account and every service on this machine, so changing it needs administrator rights",
			Caveat: "programs that carry a store of their own - git and java among them - do not read this one, " +
				"so their rows need their own commands",
		}, ""
	case report.InstanceCurrentUser:
		return thisAccountsRootFix(certificate, m, "Windows asks for confirmation in a dialog before it adds a root to "+
			"this account's store, and services running as other accounts do not read it - the LocalMachine command "+
			"reaches them too"), ""
	}
	return nil, ""
}

// thisAccountsRootFix adds one root to this account's Root store. Two rows are
// given it - the platform's own row for this account, and python reading the
// Windows stores - so the command is written once, and each row says its own
// caveat.
func thisAccountsRootFix(certificate string, m Machine, caveat string) *report.Fix {
	return &report.Fix{
		Command:      "certutil -user -addstore Root " + certificate,
		Placeholders: m.placeholders(false),
		// THIS ACCOUNT'S OWN STORE, so no administrator is needed - and Windows
		// asks the person to confirm instead, which every caveat says before it
		// surprises anybody.
		RequiresElevation: false,
		Caveat:            caveat,
	}
}

// pythonFix is the command for a python row - ADR112 part 4, decided by the owner
// 2026-10-21.
//
// ON WINDOWS IT IS THIS ACCOUNT'S Root STORE. Python's list there is what the CA
// and ROOT stores hold, gathered each time a program makes a default context -
// load_default_certs and _load_windows_store_certs in Lib/ssl.py of CPython
// 3.15.0, read 2026-10-21 - and the stores it enumerates are this account's and
// the machine's, so a root added for this account is on the list of every
// interpreter it starts. Pointing Python at a file instead was rejected in ADR112:
// SSL_CERT_FILE is read by every program on OpenSSL, not by Python alone.
//
// ON LINUX IT IS THE APPEND, to the one file Python reads. The probe names that
// file only when Python reported reading it, spelled as the platform store's row
// spells it when it is the same file, so the two rows hand a person one command.
// A Python reading only the platform's hashed directory gets none: a certificate
// counts there only under the hash of its subject, which this program does not
// compute - OBS186.
func pythonFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	switch {
	case store.StoreForm == report.StoreSystem && m.OS == "windows":
		certificate, ok := quoteFor(m.OS, m.certificate())
		if !ok {
			return nil, unwritablePath
		}
		return thisAccountsRootFix(certificate, m, "Windows asks for confirmation in a dialog before it adds a root to "+
			"this account's store, and a Python program reads the stores again each time it makes a TLS context"), ""
	case store.StoreForm == report.StoreFile && store.StorePath != "":
		command, withheld := appendPEM(store.StorePath, store.FileEnd, m)
		if withheld != "" {
			return nil, withheld
		}
		elevated, why := elevationFor(store.StorePath, m)
		return &report.Fix{
			Command:           command,
			Placeholders:      m.placeholders(false),
			RequiresElevation: elevated,
			Elevation:         why,
			Caveat:            sharedFileCaveat,
		}, ""
	}
	return nil, ""
}

// sharedFileCaveat is what an append to a file Python or pip reads leaves behind.
const sharedFileCaveat = "every program reading this file trusts the certificate too, and whatever maintains it - " +
	"update-ca-certificates or update-ca-trust, when it is the distribution's bundle - rewrites the file and drops a " +
	"certificate appended here"

// pipFix adds the certificate to the file this pip reads - ADR112 part 5,
// decided by the owner.
//
// THE FILE NAMED FOR VERIFICATION FIRST, AND THE PROBE HAS ALREADY PUT IT IN
// StorePath. Setting cert or REQUESTS_CA_BUNDLE to another file would take the
// trust the first one gives - docs/20 rule 7 - and REQUESTS_CA_BUNDLE hides cert
// without a word, which is why the command adds to what is named and never names
// something new. With nothing named, a pip on truststore reads the platform's
// file, and the probe put that file there instead. A row on the platform's store
// with no file never reaches this function - on Windows it defers to this
// account's store and takes that row's command.
//
// A PIP ON certifi ALONE WITH NOTHING NAMED GETS NO COMMAND, and says why. A file
// named with cert or REQUESTS_CA_BUNDLE takes certifi's place there instead of
// joining it - HTTPAdapter.cert_verify in requests 2.34.2, adapters.py, uses the
// named path in place of certifi's, read 2026-10-27 in the copy pip 26.2.2 carries
// - so the only command left would be one somebody has to fill with every root
// pip needs. That this replaces rather than adds is read and not measured, since
// the bench serves no publicly trusted chain.
func pipFix(store report.TrustStore, m Machine, elevated bool, why string) (*report.Fix, string) {
	if store.Variant != report.PipTruststore && !namesItsFile(store) {
		return nil, certifiAlone
	}
	command, withheld := appendPEM(store.StorePath, store.FileEnd, m)
	if withheld != "" {
		return nil, withheld
	}
	return &report.Fix{
		Command:           command,
		Placeholders:      m.placeholders(false),
		RequiresElevation: elevated,
		Elevation:         why,
		Caveat:            sharedFileCaveat,
	}, ""
}

// namesItsFile says a pip row's file was named for verification rather than
// being certifi's - the probe adds the name that did it to SelectedBy.
func namesItsFile(store report.TrustStore) bool {
	return slices.ContainsFunc(store.SelectedBy, func(name string) bool {
		switch name {
		case report.PipRequestsCABundle, report.PipCurlCABundle, report.PipCertVariable, report.PipCertSetting:
			return true
		}
		return false
	})
}

// certifiAlone is the sentence a pip on certifi alone carries in place of a
// command - pipFix has the reason.
const certifiAlone = "no command is offered for it: this pip trusts the one file certifi names, and naming another " +
	"with cert or REQUESTS_CA_BUNDLE would replace that file rather than add to it - pip 24.2 and later, without " +
	"--use-deprecated=legacy-certs, read this machine's store as well"

// distributionBundleFix is the command for the Linux platform store - ADR104,
// decided by the owner 2026-10-15: the same append git and curl get, aimed at
// the bundle the distribution keeps.
//
// THE DISTRIBUTION'S OWN TOOL WAS MEASURED AND NOT CHOSEN, because it TAKES
// AWAY. Probe S24, 2026-10-15: update-ca-certificates and update-ca-trust
// rebuild the bundle from their source directory, and in all five images where
// the tool ran, a certificate appended to the bundle by hand was gone
// afterwards. A command that drops whatever somebody added before is not
// adding, whatever it adds. The same run measured the two traps the caveat
// names: the Debian and Ubuntu tool ignores a file not named *.crt, and one RHEL
// image ships update-ca-trust unable to start.
//
// THE PRICE IS THAT THIS APPEND DOES NOT SURVIVE THE NEXT REBUILD - measured the
// same way - and the caveat says so before anybody relies on it.
func distributionBundleFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	if store.StorePath == "" {
		return nil, ""
	}
	command, withheld := appendPEM(store.StorePath, store.FileEnd, m)
	if withheld != "" {
		return nil, withheld
	}
	elevated, why := elevationFor(store.StorePath, m)
	return &report.Fix{
		Command:           command,
		Placeholders:      m.placeholders(false),
		RequiresElevation: elevated,
		Elevation:         why,
		Caveat: "update-ca-certificates and update-ca-trust rebuild this file from the distribution's own directory " +
			"and drop a certificate appended here - a copy named *.crt in /usr/local/share/ca-certificates, or one in " +
			"/etc/pki/ca-trust/source/anchors, is what survives the rebuild, and programs that carry a store of their " +
			"own - java among them - do not read this file",
	}, ""
}

// appendPEM is the command that adds one certificate to a PEM bundle without
// disturbing what is already in it.
//
// THE WINDOWS FORM IS MEASURED, NOT REASONED - 2026-08-19, on this machine.
// "copy /b a+b a" appended byte for byte: 59 plus 59 came out 118, with no byte
// order mark, no end of file marker and no newline translation. The obvious
// alternative, a ">>" redirection, is written by whichever shell the person
// happens to be in - and Windows PowerShell 5.1 writes UTF-16, which turns a
// certificate bundle into a file no TLS library will read.
//
// THE FILE'S END IS ASKED HERE, SO NO CALLER CAN SKIP IT - ADR114 B13. Both forms
// join bytes and nothing else, so a file whose last line has no line break
// would come out with one line ending the old block and beginning the new, and
// the store would lose its last certificate along with the one added. The
// templates stay as they are - a form adding the line break itself would change
// every command for a rare file, and needs the five shells of probe S18
// measured again. The second answer is the sentence a withheld command leaves
// on the row, and is empty when there is a command.
//
// A FILE --save-ca WROTE ENDS WITH A LINE BREAK, as every PEM block encoding/pem
// writes does, so the store it is appended to still ends with one afterwards.
func appendPEM(storePath string, end report.FileEnd, m Machine) (string, string) {
	platform := m.OS
	path, pathOK := quoteFor(platform, storePath)
	certificate, certificateOK := quoteFor(platform, m.certificate())
	if !pathOK || !certificateOK {
		return "", unwritablePath
	}
	if withheld := notAppendable(end); withheld != "" {
		return "", withheld
	}
	if platform == "windows" {
		return fmt.Sprintf(`cmd /c copy /b %s+%s %s`, path, certificate, path), ""
	}
	return fmt.Sprintf(`cat %s >> %s`, certificate, path), ""
}

// notAppendable is the sentence for a file whose end an append cannot be trusted
// with, and empty when it can - appendPEM says why.
func notAppendable(end report.FileEnd) string {
	switch {
	case end == report.FileEndMidLine:
		return endsMidLine
	case end != report.FileEndLineBreak:
		return endUnseen
	}
	return ""
}

// endsMidLine and endUnseen are the sentences for a file an append cannot be
// trusted with - ADR114 B13. The first is a fact about the file, and says what
// a person can do about it. The second says this program did not see the end,
// which is not the same as the file being wrong.
const (
	endsMidLine = "no command is offered for it: the file does not end with a line break, so a certificate appended " +
		"to it would continue its last line, and neither the certificate ending there nor the one appended would be " +
		"read - end the file with a line break and run this again"
	endUnseen = "no command is offered for it: a certificate appended to the file starts a line of its own only when " +
		"the file ends with a line break, and this program could not read the file to see whether it does"
)

// nodeFix is the command for a node row - ADR111 part 7, decided by the owner
// 2026-10-20. Three commands, asked in this order: turning on NODE_USE_SYSTEM_CA
// where the platform's list would close the chain, adding to the file
// NODE_EXTRA_CA_CERTS names, and setting that variable where nothing is set.
//
// ALL THREE ADD. NODE_USE_SYSTEM_CA=1 puts the certificates the system trusts
// beside the list Node is built with, and NODE_EXTRA_CA_CERTS extends that list,
// and neither takes anything out of it - Node.js doc/api/cli.md of v26.x, read
// 2026-10-20 at https://github.com/nodejs/node/blob/v26.x/doc/api/cli.md. Where
// NODE_EXTRA_CA_CERTS already names a file the certificate goes INTO that file,
// because setting it again would point Node at another file and drop every
// certificate the first one gave it - the redirect this file refuses everywhere.
//
// THE PLATFORM'S LIST COMES FIRST, because on a machine whose root reaches every
// account through the system's own store - a company's policy is the common case
// - it needs no file at all, and the file a person would be sent to find is the
// one they do not have.
//
// NONE REACHES A node ALREADY RUNNING: Node reads both variables once, when it
// starts - the same document - and every caveat says so. setx writes the
// account's environment, read by windows opened afterwards and not by the one
// it ran in - setx, Windows Commands reference, read 2026-10-20 at
// https://learn.microsoft.com/windows-server/administration/windows-commands/setx
// - and export reaches the commands this shell runs afterwards, IEEE Std
// 1003.1-2024, export, at https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html
func nodeFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	if store.StoreForm != report.StoreBuiltin {
		return nil, ""
	}
	if store.PlatformListCloses {
		return systemListFix(m), ""
	}
	if m.NodeExtraCACerts != "" {
		return nodeExtraFileFix(store, m)
	}
	certificate, ok := quoteFor(m.OS, m.certificate())
	if !ok {
		return nil, unwritablePath
	}
	// THE FILE IS READ AGAIN EACH TIME node STARTS, so a path somebody fills in
	// has to be a whole one, and a file this program wrote has to stay put.
	fullPath := "put the certificate file's full path in place of " + certificatePlaceholder
	if m.Certificate != "" {
		fullPath = "node reads this file each time it starts, so it has to stay where it is"
	}
	if m.OS == "windows" {
		return &report.Fix{
			Command:      "setx NODE_EXTRA_CA_CERTS " + certificate,
			Placeholders: m.placeholders(false),
			Caveat: fullPath + " - setx keeps it for this account and only windows opened afterwards read it, " +
				"so a node already running, and this window, keep the old value",
		}, ""
	}
	return &report.Fix{
		Command:      "export NODE_EXTRA_CA_CERTS=" + certificate,
		Placeholders: m.placeholders(false),
		Caveat: fullPath + " - export reaches this shell and what it starts from now on, so the line belongs in " +
			"the shell's profile to stay, and a node already running keeps the old value",
	}, ""
}

// systemListFix turns on the list of certificates the system trusts, which the
// probe found would close the chain for this node.
//
// NOTHING IS LEFT TO FILL IN - the certificate is already where the system keeps
// it, which is the whole point of this command. Node compares the value with
// "1" and with nothing else - HandleEnvOptions in src/node_options.cc of v26.x,
// read 2026-10-20 at https://github.com/nodejs/node/blob/v26.x/src/node_options.cc
// - so the command spells exactly that.
//
// THE VARIABLE REACHES EVERY node, not just this row's, and the caveat says
// which of them read it.
func systemListFix(m Machine) *report.Fix {
	const reach = "every node started afterwards that reads the variable - v22.19.0 and v24.6.0 onwards, and no v23 - " +
		"adds the certificates this system trusts to its own list"
	if m.OS == "windows" {
		return &report.Fix{
			Command:      "setx NODE_USE_SYSTEM_CA 1",
			Placeholders: []string{},
			Caveat: reach + ", and setx keeps it for this account and only windows opened afterwards read it, so a node " +
				"already running, and this window, keep the old value",
		}
	}
	return &report.Fix{
		Command:      "export NODE_USE_SYSTEM_CA=1",
		Placeholders: []string{},
		Caveat: reach + ", and export reaches this shell and what it starts from now on, so the line belongs in the " +
			"shell's profile to stay, and a node already running keeps the old value",
	}
}

// nodeExtraFileFix adds the certificate to the file NODE_EXTRA_CA_CERTS names.
//
// ONLY A FILE THIS node READ IS ADDED TO. A name it read nothing from - a file
// that is missing, or holds no certificate - says nothing about where Node
// would look next, and setting the variable instead would drop the choice
// somebody made. A relative name is looked up from wherever node starts, so it
// names no one file either. Both say why on the row instead.
func nodeExtraFileFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	switch {
	case !slices.Contains(store.SelectedBy, "NODE_EXTRA_CA_CERTS"):
		return nil, fmt.Sprintf("no command is offered for it: NODE_EXTRA_CA_CERTS names %s, from which this node "+
			"read no certificate, and setting the variable again would drop the file it names", m.NodeExtraCACerts)
	case !absoluteOn(m.OS, m.NodeExtraCACerts):
		return nil, fmt.Sprintf("no command is offered for it: NODE_EXTRA_CA_CERTS names %s, a relative path that "+
			"each node looks up from wherever it starts", m.NodeExtraCACerts)
	}
	command, withheld := appendPEM(m.NodeExtraCACerts, store.FileEnd, m)
	if withheld != "" {
		return nil, withheld
	}
	elevated, why := elevationFor(m.NodeExtraCACerts, m)
	return &report.Fix{
		Command:           command,
		Placeholders:      m.placeholders(false),
		RequiresElevation: elevated,
		Elevation:         why,
		Caveat:            "node reads this file when it starts, so a node already running does not see the certificate",
	}, ""
}

// wslFix is the command for the store of a distribution in WSL, run in Windows -
// ADR179, decided by the owner 2026-12-22: append the certificate to the bundle,
// and leave a copy in the folder the distribution rebuilds that bundle from.
//
// BOTH, BECAUSE EACH ALONE FALLS SHORT. The append alone works at once and is gone
// after the next rebuild, and the copy alone does nothing until one. Measured
// with probe S46 the same day in Ubuntu 26.04, Fedora 44 and Arch: with both,
// curl and Go trusted the authority at once and after a rebuild.
//
// THE PIPE IS READ BY WHICHEVER SHELL THE PERSON IS IN, and the three hand over
// different bytes - measured by S46: the Command Prompt the file as it is,
// PowerShell 7 with its line ends changed, Windows PowerShell 5.1 with a byte
// order mark in front as well, which would hide the BEGIN line. sed takes off
// whatever stands before it on that line, and nothing in the line of sh is
// special to any of the three between double quotes.
//
// NO WINDOWS ADMINISTRATOR IS NEEDED. wsl.exe -u root is root inside this
// account's own distribution and asks for no password.
func wslFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	if store.StoreForm != report.StoreFile || store.StorePath == "" || m.OS != "windows" {
		return nil, ""
	}
	certificate, ok := quoteFor(m.OS, m.certificate())
	switch {
	case !ok || !distributionName(store.Instance):
		return nil, unwritablePath
	case store.SourceFolder == "":
		return nil, noSourceFolder
	}
	if withheld := notAppendable(store.FileEnd); withheld != "" {
		return nil, withheld
	}
	return &report.Fix{
		Command: fmt.Sprintf(`type %s | wsl.exe -d %s -u root --exec sh -c "sed 's/^.*-----BEGIN/-----BEGIN/' | tee -a '%s' > '%s/%s.crt'"`,
			certificate, store.Instance, store.StorePath, store.SourceFolder, m.alias()),
		Placeholders: m.placeholders(true),
		Caveat:       wslCaveat(store.SourceFolder),
		AliasFrom:    m.Authority,
	}, ""
}
