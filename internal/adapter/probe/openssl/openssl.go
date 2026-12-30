// Package openssl answers what each openssl on PATH makes of the presented
// chain - ADR192, measured with probe S52 on 2026-12-29.
//
// openssl s_client IS WHAT PEOPLE CHECK A CERTIFICATE WITH, and its list of
// authorities is its own. A company root that Windows or the browser trusts is
// unknown to it, and an openssl installed on its own often has no list at all.
//
// THE PROGRAM IS ASKED TWICE, AND NEVER ABOUT THE NETWORK. "openssl version -v
// -d" says which build it is and which folder it was built for, and "openssl
// verify" on a certificate of the list this program found there says whether
// that openssl really reads it. The second question is what makes the answer
// one about this openssl:
//   - a distribution can build it to read another place than the folder it
//     prints. openSUSE does, and there cert.pem in that folder changes nothing.
//   - OpenSSL drops a whole file over one damaged certificate in it.
//   - on Windows a copy moved out of its installation prints the folder it no
//     longer finds.
//
// THE PRESENTED CHAIN IS JUDGED HERE, by the rule OpenSSL ends a chain with, and
// not by the program: openssl verify takes the certificates a server sent only
// from files, and this program writes none.
//
// WHAT IS NOT FOLLOWED, NAMED: the switches of a command, which can name another
// list, and the security level, which refuses a short key or an old signature in
// a chain every store closes.
package openssl

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// build is what one openssl said about itself.
type build struct {
	// path is the program as PATH reached it.
	path string
	// name is the library, the first word of its version - OpenSSL, LibreSSL.
	name string
	// major and minor are the release, zero when it could not be read.
	major, minor int
	// folder is the directory it was built to keep its files in, as printed.
	folder string
}

// folderLine opens the line "openssl version -d" prints -
// OPENSSL_version(OPENSSL_DIR) in crypto/cversion.c of OpenSSL's openssl-4.1
// branch, read 2026-12-29 at
// https://github.com/openssl/openssl/blob/openssl-4.1/crypto/cversion.c . It is a
// technical name and not a sentence, so no language changes it.
const folderLine = `OPENSSLDIR: "`

// identityOf reads the two lines "openssl version -v -d" prints. A build that
// says no folder - "OPENSSLDIR: N/A" - leaves it empty.
func identityOf(path, printed string) build {
	b := build{path: path}
	for number, line := range strings.Split(printed, "\n") {
		line = strings.TrimRight(line, "\r")
		if number == 0 {
			b.name, b.major, b.minor = release(line)
			continue
		}
		if folder, found := strings.CutPrefix(line, folderLine); found {
			b.folder = strings.TrimSuffix(folder, `"`)
		}
	}
	return b
}

// releaseNumbers is how a release begins. Digits alone, because the readers of
// numbers in the standard library take a sign as well.
var releaseNumbers = regexp.MustCompile(`^([0-9]+)\.([0-9]+)`)

// release reads "OpenSSL 4.1.1 1 Dec 2026 (Library: ...)" as the name and the
// first two numbers.
func release(line string) (name string, major, minor int) {
	words := strings.Fields(line)
	if len(words) < 2 {
		return "", 0, 0
	}
	numbers := releaseNumbers.FindStringSubmatch(words[1])
	if numbers == nil {
		return words[0], 0, 0
	}
	major, tooLong := strconv.Atoi(numbers[1])
	minor, tooLongToo := strconv.Atoi(numbers[2])
	if tooLong != nil || tooLongToo != nil {
		return words[0], 0, 0
	}
	return words[0], major, minor
}

// The two libraries whose openssl was measured.
const (
	nameOpenSSL  = "OpenSSL"
	nameLibreSSL = "LibreSSL"
)

// applePath is where macOS keeps the openssl it ships. The folder is one only
// the system can write to, so what stands there is Apple's.
const applePath = "/usr/bin/openssl"

// isApples says this is the openssl of macOS itself, whose LibreSSL asks the
// system about a chain its own list refuses - appleAsksTheSystem has the rest.
func (b build) isApples(platform string) bool {
	return platform == "darwin" && filepath.ToSlash(b.path) == applePath && b.name == nameLibreSSL
}

// readsWindowsStores says this build can be told to use Windows' own stores, with
// -CAstore org.openssl.winstore:// - since OpenSSL 3.2, CHANGES.md of the
// openssl-4.1 branch, read 2026-12-29 at
// https://github.com/openssl/openssl/blob/openssl-4.1/CHANGES.md . Measured the
// same day: OpenSSL 4.1.1 installed on its own refused example.com, and trusted
// it with that switch.
func (b build) readsWindowsStores(platform string) bool {
	return platform == "windows" && (b.major > 3 || b.major == 3 && b.minor >= 2)
}
