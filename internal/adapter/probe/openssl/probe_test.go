package openssl

import (
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

func text(value string) *string { return &value }

// theCase is one machine and what its row has to say.
type theCase struct {
	name  string
	world world
	want  string
	// path is the store the row names, and says a part of its sentence.
	path, says string
}

func (c theCase) check(t *testing.T) {
	t.Helper()
	store := c.world.row(t)
	if got := answer(store); got != c.want {
		t.Errorf("got %q, want %q: %+v", got, c.want, store)
	}
	if spelled(store.StorePath) != spelled(c.path) || (c.path != "") != (store.StoreForm == report.StoreFile) {
		t.Errorf("the row names %s %q, want %q", store.StoreForm, store.StorePath, c.path)
	}
	if !strings.Contains(store.NotAssessed, c.says) {
		t.Errorf("the row says %q, want %q in it", store.NotAssessed, c.says)
	}
}

const debianBundle = "/etc/ssl/certs/ca-certificates.crt"

func TestTheListThisOpensslReadsIsTheOneJudged(t *testing.T) {
	b := newBench(t)
	d := debian(b)
	both := list509(b.other, b.root)

	fedora := d.with(map[string]string{debianBundle: "", "/etc/pki/tls/certs/ca-bundle.crt": both})
	fedora.program.folder, fedora.program.file = `OPENSSLDIR: "/etc/pki/tls"`, ""
	fedora.program.directory, fedora.links = "/etc/pki/tls/certs", nil

	suse := d.with(map[string]string{debianBundle: "", "/etc/ssl/certs/0a1b2c3d.0": "", suseFile: both,
		"/etc/ssl/cert.pem": list509(b.inter), "/etc/os-release": releaseOf("opensuse-leap")})
	suse.program.file, suse.program.directory, suse.links = suseFile, suseDirectory, nil
	unnamed := suse.with(map[string]string{"/etc/os-release": releaseOf("a derivative of it")})

	moved := d.with(map[string]string{debianBundle: both})
	moved.program.folder, moved.program.file = `OPENSSLDIR: "/nix/store/openssl/etc/ssl"`, debianBundle
	moved.program.directory, moved.links = "/nix/store/openssl/etc/ssl/certs", nil

	expired := d.with(map[string]string{debianBundle: list509(b.root)})
	expired.chain = [][]byte{b.leaf, b.inter}

	for _, c := range []theCase{
		{"Debian without the authority", d, refuses, debianBundle, ""},
		{"Debian with it in the file", d.with(map[string]string{debianBundle: both}), trusts, debianBundle, ""},
		{"Debian with it in the directory alone", d.with(map[string]string{"/etc/ssl/certs/deadbeef.0": list509(b.root)}),
			trusts, debianBundle, ""},
		{"a name OpenSSL never opens", d.with(map[string]string{"/etc/ssl/certs/company.crt": list509(b.root)}),
			refuses, debianBundle, ""},
		{"an intermediate alone ends no chain", d.with(map[string]string{debianBundle: list509(b.other, b.inter)}),
			refuses, debianBundle, ""},
		{"Fedora, a directory and no file, refuses what only the bundle holds", fedora.with(map[string]string{
			"/etc/pki/tls/certs/0a1b2c3d.0": list509(b.other)}), refuses, "", ""},
		{"Fedora with it in the directory", fedora.with(map[string]string{
			"/etc/pki/tls/certs/0a1b2c3d.0": list509(b.root)}), trusts, "", ""},
		{"openSUSE reads another place than it prints", suse, trusts, suseFile, ""},
		{"a build that reads the platform's bundle and prints another folder", moved, trusts, debianBundle, ""},
		{"SUSE's places under a name nobody listed", unnamed, unknown, "", "it does not accept a certificate from /etc/ssl/cert.pem"},
		{"one damaged certificate drops the file", d.with(map[string]string{debianBundle: both + damaged()}), unknown, "",
			"OpenSSL drops a whole file over one damaged certificate"},
		{"a damaged file is not hidden by a sound directory", d.with(map[string]string{
			debianBundle: both + damaged(), "/etc/ssl/certs/deadbeef.0": list509(b.root)}), unknown, "", "/etc/ssl/cert.pem"},
		{"a file with a key and no certificate is no list", d.with(map[string]string{
			debianBundle: block("PRIVATE KEY", b.leaf), "/etc/ssl/certs/deadbeef.0": list509(b.root)}), trusts, "", ""},
		{"an old label OpenSSL still reads", d.with(map[string]string{debianBundle: block("X509 CERTIFICATE", b.root)}),
			trusts, debianBundle, ""},
	} {
		t.Run(c.name, c.check)
	}
}

func TestWhatCannotBeReadLeavesTheAnswerOpen(t *testing.T) {
	b := newBench(t)
	d := debian(b)
	shut := func(name string) world {
		w := d
		w.shut = map[string]bool{name: true}
		return w
	}
	moved := d.with(map[string]string{"/etc/ssl/certs/deadbeef.0": list509(b.root)})
	moved.program.directory = "/elsewhere"

	for _, c := range []theCase{
		{"the file", shut("/etc/ssl/cert.pem"), unknown, "", "this program could not read (blocked by a test)"},
		{"the directory, once the file refused", shut("/etc/ssl/certs"), unknown, debianBundle,
			"it also reads the directory /etc/ssl/certs"},
		{"a directory this openssl does not read", moved, unknown, debianBundle, "it does not accept a certificate from"},
		{"a file under OpenSSL's own label", d.with(map[string]string{debianBundle: trustedFor(b.root)}), unknown, "",
			"under the label TRUSTED CERTIFICATE"},
		{"a directory entry under that label that would close the chain", d.with(map[string]string{
			"/etc/ssl/certs/deadbeef.0": trustedFor(b.root)}), unknown, debianBundle, "with a list of the uses"},
		{"one that would not close it changes nothing", d.with(map[string]string{
			"/etc/ssl/certs/deadbeef.0": trustedFor(b.inter)}), refuses, debianBundle, ""},
	} {
		t.Run(c.name, c.check)
	}

	closed := shut("/etc/ssl/certs").with(map[string]string{debianBundle: list509(b.root)})
	if got := answer(closed.row(t)); got != trusts {
		t.Errorf("a file that closes the chain needs no directory, and the row is %s", got)
	}
}

// Without a list the row says what gives this openssl one, and that is another
// thing in a container without the package than for a build of somebody's own.
func TestAnOpensslOfLinuxWithNoListIsToldWhatGivesItOne(t *testing.T) {
	bare := debian(newBench(t)).with(map[string]string{debianBundle: "", "/etc/ssl/certs/0a1b2c3d.0": ""})
	bare.links = nil
	own := debian(newBench(t))
	own.program.folder, own.program.file = `OPENSSLDIR: "/opt/openssl/ssl"`, "/opt/openssl/ssl/cert.pem"
	own.program.directory = "/opt/openssl/ssl/certs"

	for _, c := range []theCase{
		{"without the package", bare, unknown, "", "installing the ca-certificates package puts one on this system"},
		{"built for a folder of its own", own, unknown, "", "adding -CAfile " + debianBundle + " to a command makes it use"},
	} {
		t.Run(c.name, c.check)
	}
}

// The variables replace one half each, and one set to nothing is not one that is
// not set - probe S52.
func TestTheVariablesReplaceTheirOwnHalf(t *testing.T) {
	b := newBench(t)
	d := debian(b).with(map[string]string{"/company/ca.pem": list509(b.root), "/company/hashed/deadbeef.0": list509(b.root)})
	set := func(certFile, certDir *string) world {
		w := d
		w.env.CertFile, w.env.CertDir = certFile, certDir
		return w
	}
	emptied := set(text(""), nil)

	for _, c := range []theCase{
		{"a file with the authority", set(text("/company/ca.pem"), nil), trusts, "/company/ca.pem", ""},
		{"a file that is not there leaves the directory", set(text("/company/missing.pem"), nil), refuses, "", ""},
		{"a file set to nothing leaves the directory", emptied, refuses, "", ""},
		{"and the directory can close the chain", emptied.with(map[string]string{
			"/etc/ssl/certs/deadbeef.0": list509(b.root)}), trusts, "", ""},
		{"a relative file", set(text("ca.pem"), nil), unknown, "", "SSL_CERT_FILE names ca.pem, which depends on the directory"},
		{"a directory with the authority", set(nil, text(":/company/hashed")), trusts, debianBundle, ""},
		{"a relative directory", set(nil, text("hashed:/company")), unknown, debianBundle, "SSL_CERT_DIR names hashed"},
		{"a relative directory beside a file that closes the chain", set(text("/company/ca.pem"), text("hashed")), trusts,
			"/company/ca.pem", ""},
		{"both set to nothing", set(text(""), text("")), unknown, "", "SSL_CERT_FILE and SSL_CERT_DIR name no place to look " +
			"for one, and adding -CAfile and a file of authorities"},
	} {
		t.Run(c.name, c.check)
	}

	if got := set(text("/company/ca.pem"), text("")).row(t).SelectedBy; !slices.Equal(got,
		[]string{"PATH", "SSL_CERT_FILE", "SSL_CERT_DIR"}) {
		t.Errorf("the row is selected by %v", got)
	}
	if got := d.row(t).SelectedBy; !slices.Equal(got, []string{"PATH"}) {
		t.Errorf("a machine without the variables is selected by %v", got)
	}
}

func windows(b bench, program, folder, file string) world {
	w := debian(b).with(map[string]string{debianBundle: "", "/etc/ssl/certs/0a1b2c3d.0": "", "/usr/bin/openssl": "",
		program: "a program"})
	w.platform, w.links = "windows", nil
	w.path = []string{strings.TrimSuffix(program, "/openssl.exe")}
	w.program.folder, w.program.file, w.program.directory = `OPENSSLDIR: "`+folder+`"`, file, ""
	return w
}

func TestTheOpensslOfWindows(t *testing.T) {
	b := newBench(t)
	own := `C:\Program Files\Common Files\SSL`
	alone := windows(b, "C:/Program Files/OpenSSL/bin/openssl.exe", own, own+`\cert.pem`)
	older := alone
	older.program.version = "OpenSSL 3.1.4 24 Oct 2023 (Library: OpenSSL 3.1.4 24 Oct 2023)"
	gitFile := "C:/Program Files/Git/ucrt64/etc/ssl/cert.pem"
	git := windows(b, "C:/Program Files/Git/ucrt64/bin/openssl.exe", "/ucrt64/etc/ssl", gitFile).with(
		map[string]string{gitFile: list509(b.root)})
	carried := git.with(map[string]string{"C:/tools/bin/openssl.exe": "a copy", "C:/tools/ucrt64/etc/ssl/cert.pem": list509(b.other)})
	carried.path = []string{"C:/tools/bin"}
	named := alone.with(map[string]string{"C:/company/hashed/deadbeef.0": list509(b.root)})
	named.env.CertDir = text(`;C:\company\hashed`)

	for _, c := range []theCase{
		{"on its own, with no list", alone, unknown, "", "-CAstore org.openssl.winstore://"},
		{"one too old to use the stores of Windows", older, unknown, "", "adding -CAfile and a file of authorities"},
		{"on its own, given a list", alone.with(map[string]string{own + `\cert.pem`: list509(b.root)}), trusts,
			own + `\cert.pem`, ""},
		{"Git for Windows", git, trusts, gitFile, ""},
		{"a copy moved elsewhere does not read what stands there", carried, unknown, "", "it does not accept a certificate from"},
		{"SSL_CERT_DIR is split at a semicolon", named, trusts, "", ""},
	} {
		t.Run(c.name, c.check)
	}
	if got := alone.row(t).NotAssessed; !strings.Contains(got, own+`\cert.pem or `+own+`\certs`) {
		t.Errorf("the row does not say where it looked: %s", got)
	}
}

func TestTheOpensslOfMacOSIsNeverAskedToVerify(t *testing.T) {
	b := newBench(t)
	mac := debian(b).with(map[string]string{debianBundle: "", "/etc/ssl/certs/0a1b2c3d.0": "",
		"/private/etc/ssl/cert.pem": list509(b.other)})
	mac.platform, mac.links = "darwin", nil
	mac.program = program{version: "LibreSSL 3.3.6", folder: `OPENSSLDIR: "/private/etc/ssl"`, system: true,
		file: "/private/etc/ssl/cert.pem", directory: "/private/etc/ssl/certs"}
	mac.env.CertFile, mac.env.CertDir = text("/company/ca.pem"), text("relative")
	apples := "/private/etc/ssl/cert.pem"
	elsewhere := mac.with(map[string]string{"/opt/bin/openssl": "another build"})
	elsewhere.path = []string{"/opt/bin"}

	for _, c := range []theCase{
		{"its own list closes the chain", mac.with(map[string]string{apples: list509(b.root)}), trusts, apples, ""},
		{"its own list does not, and the system is asked", mac, unknown, apples, "then asks macOS"},
		{"a LibreSSL somebody else built", elsewhere, unknown, "", "a library other than OpenSSL"},
	} {
		t.Run(c.name, c.check)
	}
	for _, command := range *mac.asked {
		if strings.Contains(command, "verify") {
			t.Errorf("the openssl of macOS was started with %q, and it may ask the network", command)
		}
	}
}

func TestAnOpensslThatDoesNotAnswer(t *testing.T) {
	b := newBench(t)
	d := debian(b)
	saying := func(version, folder string) world {
		w := d
		w.program.version, w.program.folder = version, folder
		return w
	}
	failing, refusing, silent := d, d, d
	failing.program.failing = map[string]error{"version": errBlocked}
	refusing.program.code = map[string]int{"version": 1}
	silent.program.failing = map[string]error{"verify": errBlocked}

	for _, c := range []theCase{
		{"it did not start", failing, unknown, "", "it could not be asked which folder it was built for: blocked by a test"},
		{"it ended with an error", refusing, unknown, "", "it ended with code 1"},
		{"it could not be asked about its list", silent, unknown, "", "it could not be asked whether it reads /etc/ssl/cert.pem"},
		{"it names no folder", saying(modern, "OPENSSLDIR: N/A"), unknown, "", "it does not say which folder"},
		{"it is another library", saying("BoringSSL", sslFolder), unknown, "", "a library other than OpenSSL"},
		{"it is another library that says a version", saying("AWS-LC 1.60.0", sslFolder), unknown, "", "a library other than OpenSSL"},
	} {
		t.Run(c.name, c.check)
	}
}

// THE PROGRAM IS STARTED WITH TWO QUESTIONS AND NO OTHER, and neither of them can
// reach the network or write a file - ADR192 and inviolable rules 14 and 16.
func TestTheProgramIsAskedNothingElse(t *testing.T) {
	b := newBench(t)
	d := debian(b).with(map[string]string{"/etc/ssl/certs/deadbeef.0": list509(b.root)})
	d.row(t)
	want := []string{
		"/usr/bin/openssl version -v -d",
		"/usr/bin/openssl verify -no-CApath -no_check_time -partial_chain /etc/ssl/cert.pem",
		"/usr/bin/openssl verify -no-CAfile -no_check_time -partial_chain /etc/ssl/certs/deadbeef.0",
	}
	got := *d.asked
	for i := range got {
		got[i] = spelled(got[i])
	}
	if !slices.Equal(got, want) {
		t.Errorf("the program was started with\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Equal(*d.withheld, []string{"SSLKEYLOGFILE", "OPENSSL_CONF"}) {
		t.Errorf("the program was started without %v", *d.withheld)
	}
}

func TestEachOpensslOnPATHIsARowOfItsOwn(t *testing.T) {
	b := newBench(t)
	d := debian(b).with(map[string]string{"/opt/homebrew/bin/openssl": "another program", "/usr/local/bin/openssl": "a link"})
	d.path = []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"}
	d.links["/usr/local/bin/openssl"] = "/opt/homebrew/bin/openssl"
	var got []string
	for _, store := range d.rows(t) {
		got = append(got, spelled(store.Instance))
	}
	if want := []string{"/opt/homebrew/bin/openssl", "/usr/bin/openssl"}; !slices.Equal(got, want) {
		t.Errorf("got rows for %v, want %v", got, want)
	}
	d.path = []string{"/nowhere"}
	if rows := d.rows(t); len(rows) != 0 {
		t.Errorf("a machine without openssl got %+v", rows)
	}
}

// A chain that is out of date is refused whatever the list holds, so no other
// place is asked about it.
func TestARefusalForAnotherReasonAsksNoDirectory(t *testing.T) {
	b := newBench(t)
	d := debian(b).with(map[string]string{debianBundle: list509(b.root)})
	d.shut = map[string]bool{"/etc/ssl/certs": true}
	d.chain = [][]byte{expiredUnder(t)[0]}
	own := d.with(map[string]string{debianBundle: list509(d.chain[0])})
	store := own.row(t)
	if answer(store) != refuses || store.TrustFailure == report.UnknownAuthority {
		t.Errorf("an expired certificate that is on the list itself gave %+v", store)
	}
}

func TestTheVariablesAreReadAsSetOrNotSet(t *testing.T) {
	held := map[string]string{"SSL_CERT_FILE": "", "SSL_CERT_DIR": "/a"}
	env := EnvironmentFrom(func(name string) (string, bool) { value, set := held[name]; return value, set }, "linux")
	if env.Platform != "linux" || env.CertFile == nil || *env.CertFile != "" || env.CertDir == nil || *env.CertDir != "/a" {
		t.Errorf("read %+v", env)
	}
	if none := EnvironmentFrom(func(string) (string, bool) { return "", false }, "linux"); none.CertFile != nil || none.CertDir != nil {
		t.Errorf("variables nobody set were read as %+v", none)
	}
}
