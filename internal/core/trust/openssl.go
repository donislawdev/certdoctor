package trust

import "github.com/donislawdev/certdoctor/internal/core/report"

// opensslDescriptor is the entry of the registry in descriptor.go for the
// openssl programs on PATH - ADR192.
var opensslDescriptor = Descriptor{
	ID:      report.RuntimeOpenSSL,
	Runtime: report.RuntimeOpenSSL,
	TrustSource: "the list this openssl was built to read - cert.pem and the directory certs in the folder it prints, " +
		"or the file SSL_CERT_FILE and the directory SSL_CERT_DIR name in place of each - in which only a self-signed " +
		"certificate ends a chain, and the openssl itself is asked whether it reads that list",
	Source: Measured,
	Evidence: "Measured 2026-12-29 with probe S52, OpenSSL 1.1.1 to 4.1 in RHEL 8, 9 and 10, Debian 13, Ubuntu 22.04 " +
		"and 26.04, Alpine, Fedora 44, Arch and openSUSE Leap 16, six copies on Windows and two on macOS 27.2, with " +
		"generated chains checked by the program itself. The file and the directory are read together, each variable " +
		"replaces only its own half and one set to nothing switches it off, a directory counts only under hashed names, " +
		"an intermediate alone ends no chain, and one damaged certificate makes OpenSSL drop the whole file. openssl " +
		"verify on the first certificate of a file, with the directory switched off, ended with code 0 exactly where " +
		"that file was read. openSUSE prints /etc/ssl and reads /var/lib/ca-certificates, by the patch " +
		"openssl-truststore.patch of its package. OpenSSL 4.1.1 installed on its own on Windows has no list and refused " +
		"every server. The openssl of macOS, a LibreSSL, asks macOS after its own list refuses. Read beside it in " +
		"crypto/x509/by_file.c, by_dir.c and apps/version.c of OpenSSL's openssl-4.1 branch. Not followed: a list named " +
		"with a switch of one command, and the security level, which refuses short keys and old signatures.",
	FixSource: Measured,
	FixEvidence: "Measured 2026-12-29 with probe S52: a root appended to the file an openssl reads was trusted by it at " +
		"once in each of the eight distributions where it reads a file, and in the copies of Git for Windows, MSYS2 and Cygwin. " +
		"The command is the append git, curl and python get, so it takes nothing away. An openssl that reads only a " +
		"directory gets none: a certificate counts there under a hash of its subject.",
}

// opensslFix adds the certificate to the file this openssl reads - ADR192,
// decided by the owner 2026-12-29.
//
// THE FILE IS ONE THE PROBE HAS SEEN IT READ, so the command is never aimed at a
// file that changes nothing. A new SSL_CERT_FILE was rejected: the variable is read
// by Python, curl, Go and Node too, and would replace the list of each of them.
func opensslFix(store report.TrustStore, m Machine) (*report.Fix, string) {
	if store.StoreForm != report.StoreFile || store.StorePath == "" {
		return nil, hashedDirectoryOnly
	}
	caveat := sharedFileCaveat
	if m.OS != "linux" {
		caveat = "every program reading this file trusts the certificate too, and an update of whatever installed the " +
			"file may write it anew and drop a certificate appended here"
	}
	elevated, why := elevationFor(store.StorePath, m)
	return appendingFix(store, m, elevated, why, caveat)
}

// hashedDirectoryOnly is the sentence for an openssl with no file of authorities,
// as Fedora 44 and Ubuntu 22.04 build it.
const hashedDirectoryOnly = "no command is offered for it: this openssl reads only a directory, where a certificate " +
	"counts under a name made from a hash of its subject - update-ca-certificates or update-ca-trust puts one there, and " +
	"-CAfile with the certificate makes a single command trust it"
