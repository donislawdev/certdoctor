package openssl

import (
	"path"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// The two variables OpenSSL's default store is moved with. Each replaces its own
// half - the file or the directory - and leaves the other as it was, and one set
// to nothing switches its half off - by_file.c and by_dir.c in crypto/x509 of
// OpenSSL 1.1.1w, 3.0, 3.5, 4.0 and 4.1, read 2026-12-29 at
// https://github.com/openssl/openssl , and measured the same day with probe S52
// from OpenSSL 1.1.1 to 4.1.
const (
	fileVariable      = "SSL_CERT_FILE"
	directoryVariable = "SSL_CERT_DIR"
)

// Environment is what this package is handed by the entry point, so it reads no
// variable of its own.
type Environment struct {
	// Platform is the platform this program runs on, as runtime.GOOS spells it.
	Platform string
	// CertFile and CertDir are SSL_CERT_FILE and SSL_CERT_DIR, nil when not set.
	// One set to nothing is not one that is not set.
	CertFile, CertDir *string
}

// EnvironmentFrom reads the two variables through lookup.
func EnvironmentFrom(lookup func(string) (string, bool), platform string) Environment {
	env := Environment{Platform: platform}
	if value, set := lookup(fileVariable); set {
		env.CertFile = &value
	}
	if value, set := lookup(directoryVariable); set {
		env.CertDir = &value
	}
	return env
}

// places are where one openssl looks for its list of authorities.
type places struct {
	// files are the files its list may be in, the one it is built or told to read
	// first. A second one is there only where a distribution may have moved the
	// default - defaults has the reason - and counts only when that openssl
	// accepts it.
	files []string
	// dirs are its directories of hashed names, and relative the first one named
	// by a relative path, which is no one directory.
	dirs     probe.CADirectories
	relative string
	// settings are the variables that chose either half.
	settings []string
}

// placesOf says where this openssl looks, or why that cannot be said.
func (m machine) placesOf(b build) (places, string) {
	files, directory := m.defaults(b)
	p := places{files: files}
	if b.isApples(m.env.Platform) {
		// LibreSSL reads neither variable, measured on macOS 27.2.
		p.dirs, _ = probe.HashedDirectories(nil, directory, m.env.Platform)
		return p, ""
	}
	if named := m.env.CertFile; named != nil {
		p.settings, p.files = append(p.settings, fileVariable), nil
		switch {
		case *named == "":
		case !probe.NamesOnePlace(*named, m.env.Platform):
			return p, fileVariable + " names " + *named + ", which depends on the directory openssl is started in, so " +
				"what it makes of the chain is undetermined"
		default:
			p.files = []string{*named}
		}
	}
	if m.env.CertDir != nil {
		p.settings = append(p.settings, directoryVariable)
	}
	p.dirs, p.relative = probe.HashedDirectories(m.env.CertDir, directory, m.env.Platform)
	return p, ""
}

// The places SUSE builds its OpenSSL to read, while the folder it prints stays
// /etc/ssl. There cert.pem in that folder is read by nothing: measured with probe
// S52 in openSUSE Leap 16.0 on 2026-12-29, a root appended to it was not trusted.
//
// SOURCE, inviolable rule 18: openssl-truststore.patch, "Don't use the legacy
// /etc/ssl/certs directory anymore", in the openssl-3 and openssl-1_1 packages,
// read 2026-12-29 at https://build.opensuse.org/public/source/ under
// openSUSE:Factory/openssl-3, SUSE:SLE-15-SP6:GA/openssl-3,
// SUSE:SLE-15-SP4:GA/openssl-1_1 and SUSE:SLFO:Main/openssl-3.
const (
	suseFolder    = "/etc/ssl"
	suseFile      = "/var/lib/ca-certificates/ca-bundle.pem"
	suseDirectory = "/var/lib/ca-certificates/openssl"
)

// suse are the distributions that carry that patch, by the ID os-release gives.
var suse = map[string]bool{"opensuse-leap": true, "opensuse-tumbleweed": true, "sles": true}

// defaults are the file and the directory a build reads with neither variable set:
// cert.pem and certs in the folder it was built for - X509_CERT_FILE and
// X509_CERT_DIR in include/internal/common.h of OpenSSL's openssl-4.1 branch,
// read 2026-12-29.
//
// ON LINUX THE PLATFORM'S BUNDLE IS A SECOND CANDIDATE, for a build whose
// distribution moved the default the way SUSE did and which nobody here knows
// about. It is asked about like the first one, so a build that does not read it
// says so: Fedora 44 and Ubuntu 22.04, which read only the directory, refused it.
func (m machine) defaults(b build) (files []string, directory string) {
	platform := m.env.Platform
	if platform == "linux" && b.folder == suseFolder && suse[probe.Distribution(m.disk.Source, probe.LinuxReleases)] {
		return []string{suseFile}, suseDirectory
	}
	folder := b.folder
	if platform == "windows" {
		folder = onWindows(b.folder, b.path)
	}
	files = []string{within(folder, "cert.pem", platform)}
	if platform == "linux" {
		if bundle, _, _ := probe.FirstBundle(m.disk.Source, probe.LinuxBundles); bundle != "" &&
			probe.IdentityKey(m.disk.Resolve, bundle) != probe.IdentityKey(m.disk.Resolve, files[0]) {
			files = append(files, bundle)
		}
	}
	return files, within(folder, "certs", platform)
}

// onWindows is the folder a build prints, as a path of this machine.
//
// THE openssl OF MSYS2, OF GIT FOR WINDOWS AND OF CYGWIN PRINTS A PATH INSIDE ITS
// OWN INSTALLATION - "/ucrt64/etc/ssl", "/usr/ssl", "/etc/pki/tls" - and finds that
// installation from where the program stands. Measured with probe S52 on
// 2026-12-29: <root>\ucrt64\bin\openssl.exe and <root>\usr\bin\openssl.exe read
// that path under <root>, and <root>\bin\openssl.exe of Cygwin under <root> too. A
// copy moved to another folder read nothing, and there this path leads nowhere as
// well.
func onWindows(folder, program string) string {
	if !strings.HasPrefix(folder, "/") {
		return folder
	}
	installation := path.Dir(path.Dir(strings.ReplaceAll(program, `\`, "/")))
	first, _, _ := strings.Cut(folder[1:], "/")
	if strings.EqualFold(path.Base(installation), first) {
		installation = path.Dir(installation)
	}
	return installation + folder
}

// within is a name in a folder, spelled the way the platform spells a path.
func within(folder, name, platform string) string {
	if platform == "windows" {
		return strings.ReplaceAll(strings.TrimRight(folder, `\/`)+"/"+name, "/", `\`)
	}
	return path.Join(folder, name)
}
