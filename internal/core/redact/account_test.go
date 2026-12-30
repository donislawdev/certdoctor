package redact

import (
	"strings"
	"testing"
)

// TestTheAccountNameGoesAndThePathStays is ADR182 over every place the systems
// this program ships for keep accounts in.
//
// A row whose want equals its input stands for "nothing here names a person",
// and those rows are the canary: a rule that masked every segment after any
// "home" or "Users" would pass the rest.
func TestTheAccountNameGoesAndThePathStays(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"a Windows profile", `C:\Users\bob\AppData\Roaming\npm`, `C:\Users\[name-1]\AppData\Roaming\npm`},
		{"in another case and with the other slash", `c:/USERS/bob/ca.pem`, `c:/USERS/[name-1]/ca.pem`},
		{"escaped, as a configuration file holds it", `C:\\Users\\bob\\ca.pem`, `C:\\Users\\[name-1]\\ca.pem`},
		{"a name with a space", `C:\Users\bob bobby\ca.pem`, `C:\Users\[name-1]\ca.pem`},
		{"Git Bash", `/c/Users/bob/.gitconfig`, `/c/Users/[name-1]/.gitconfig`},
		{"WSL", `/mnt/c/Users/bob/ca.pem`, `/mnt/c/Users/[name-1]/ca.pem`},
		{"a share", `\\files\Users\bob\ca.pem`, `\\files\Users\[name-1]\ca.pem`},
		{"an administrative share", `\\files\c$\Users\bob\ca.pem`, `\\files\c$\Users\[name-1]\ca.pem`},
		{"a WSL home seen from Windows", `\\wsl.localhost\Ubuntu\home\bob\ca.pem`, `\\wsl.localhost\Ubuntu\home\[name-1]\ca.pem`},
		{"Linux", `/home/bob/.config/pip/pip.conf`, `/home/[name-1]/.config/pip/pip.conf`},
		{"Fedora Silverblue", `/var/home/bob/ca.pem`, `/var/home/[name-1]/ca.pem`},
		{"macOS", `/Users/bob/Library/ca.pem`, `/Users/[name-1]/Library/ca.pem`},
		{"a file URL", `file:///home/bob/proxy.pac`, `file:///home/[name-1]/proxy.pac`},
		{"a setting", `-Djavax.net.ssl.trustStore=/home/bob/ca.jks`, `-Djavax.net.ssl.trustStore=/home/[name-1]/ca.jks`},
		{"a printed command", `certutil -addstore Root "C:\Users\bob\ca.pem"`, `certutil -addstore Root "C:\Users\[name-1]\ca.pem"`},
		{"a list of paths", `/home/bob/bin:/home/bobby/bin:/usr/bin`, `/home/[name-1]/bin:/home/[name-2]/bin:/usr/bin`},
		{"two homes on one path", `/home/bob//home/bobby/x`, `/home/[name-1]//home/[name-2]/x`},

		{"the home itself, in a sentence", `C:\Users\bob is not readable`, `C:\Users\[name-1] is not readable`},
		{"the home itself, ending a sentence", `read from /home/bob` + `.`, `read from /home/[name-1].`},
		{"the home itself, in brackets", `(/home/bob)`, `(/home/[name-1])`},
		{"the home itself, in a list", `C:\Users\bob;D:\tools`, `C:\Users\[name-1];D:\tools`},

		{"the bare word", `bob runs node on build`, `bob runs node on build`},
		{"a home further down a path", `/opt/app/home/` + `lib/ca.pem`, `/opt/app/home/` + `lib/ca.pem`},
		{"the store of every Java on macOS", `/Library/Java/jdk.jdk/Contents/Home/lib/security/cacerts`,
			`/Library/Java/jdk.jdk/Contents/Home/lib/security/cacerts`},
		{"a page of a site", `https://api.example/home/` + `page`, `https://[host-1]/home/` + `page`},
		{"the shared directory of Windows", `C:\Users\` + `Public\ca.pem`, `C:\Users\` + `Public\ca.pem`},
		{"Homebrew on Linux", `/home/` + `linuxbrew/.linuxbrew/etc/ca.pem`, `/home/` + `linuxbrew/.linuxbrew/etc/ca.pem`},
		{"nothing after the separator", `/home/ and C:\Users\`, `/home/ and C:\Users\`},
		{"a drive with no such directory", `C:\tools\bob\ca.pem`, `C:\tools\bob\ca.pem`},
	} {
		r := New(Everything)
		got := r.Text(c.in)
		if got != c.want {
			t.Errorf("%s:\n   in: %s\n  got: %s\n want: %s", c.name, c.in, got, c.want)
		}
		if again := r.Text(got); again != got {
			t.Errorf("%s: masked twice it reads %s", c.name, again)
		}
		if plain := New(Credentials).Text(c.in); plain != c.in {
			t.Errorf("%s: the weaker mode changed a path: %s", c.name, plain)
		}
	}
}

// TestAHomeKeptSomewhereElseIsMaskedToo: the caller hands over where this
// account lives, because no list of places holds every profile share and disk.
func TestAHomeKeptSomewhereElseIsMaskedToo(t *testing.T) {
	for _, c := range []struct{ home, in, want string }{
		{`D:\profiles\bob`, `read d:\Profiles\BOB\ca.pem`, `read d:\Profiles\[name-1]\ca.pem`},
		{`D:\profiles\bob`, `D:/profiles/bob`, `D:/profiles/[name-1]`},
		{`\\files\homes\bob`, `\\files\homes\bob\ca.pem`, `\\files\homes\[name-1]\ca.pem`},
		{`/data/people/bob`, `SSL_CERT_FILE=/data/people/bob/ca.pem`, `SSL_CERT_FILE=/data/people/[name-1]/ca.pem`},
		{`/data/people/bob`, `/data/people/bob:/data/people/bob/bin`, `/data/people/[name-1]:/data/people/[name-1]/bin`},
		{`/data/people/bob`, `/data/people/bob.`, `/data/people/[name-1].`},
		// One account, whichever of its two spellings a program reports.
		{`C:\Users\bob`, `C:\Users\bob\a and /c/users/BOB/b`, `C:\Users\[name-1]\a and /c/users/[name-1]/b`},
		// The canaries: another account, the same words on another path, and a
		// home that names nobody.
		{`/data/people/bob`, `/data/people/bob.corp/ca.pem`, `/data/people/bob.corp/ca.pem`},
		{`/data/people/bob`, `/data/people/bobby/ca.pem`, `/data/people/bobby/ca.pem`},
		{`/data/people/bob`, `/srv/data/people/bob/ca.pem`, `/srv/data/people/bob/ca.pem`},
		{`/data/people/bob`, `/DATA/people/bob`, `/DATA/people/bob`},
		{`/root`, `/root/.gitconfig`, `/root/.gitconfig`},
		{`/var/root`, `/var/root/.gitconfig`, `/var/root/.gitconfig`},
		{``, `/data/people/bob`, `/data/people/bob`},
		{`/`, `/data`, `/data`},
	} {
		if got := New(Everything, Home(c.home)).Text(c.in); got != c.want {
			t.Errorf("home %q:\n   in: %s\n  got: %s\n want: %s", c.home, c.in, got, c.want)
		}
	}
}

// TestAnAccountInAPathIsNotAHost: a build machine and the account on it are
// often both called build. The directory belongs to the account, and the reader
// is told which of the two they are looking at.
func TestAnAccountInAPathIsNotAHost(t *testing.T) {
	r := New(Everything, Host("build"), Home("/home/build"))
	got := r.Text("https://build/ reads /home/build/ca.pem, and build answered")
	if want := "https://[host-1]/ reads /home/[name-1]/ca.pem, and [host-1] answered"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestAnErrorKeepsItsAddressesAndLosesTheAccount: a text that is no report is
// masked in its paths alone, in either mode.
func TestAnErrorKeepsItsAddressesAndLosesTheAccount(t *testing.T) {
	const said = "/home/bob/certdoctor is not there, and /data/people/bobby is. Give an address such as https://example.com"
	const want = "/home/[name-1]/certdoctor is not there, and /data/people/[name-2] is. Give an address such as https://example.com"
	for _, mode := range []Mode{Credentials, Everything} {
		if got := New(mode, Home("/data/people/bobby")).Accounts(said); got != want {
			// The number follows the order the names are met in, the account's
			// own first.
			if other := "/home/[name-2]/certdoctor is not there, and /data/people/[name-1] is. Give an address such as https://example.com"; got != other {
				t.Errorf("mode %v: %q", mode, got)
			}
		}
	}
}

// controlAccount is the account of the control run, as controlSecret is its
// secret.
const controlAccount = "CONTROLACCOUNT"

// FuzzAnAccountInAPathNeverSurvives: whatever the account is called and
// whatever stands around the path, the name is not in what comes out.
func FuzzAnAccountInAPathNeverSurvives(f *testing.F) {
	for _, s := range []struct{ name, before, after string }{
		{"bob", "", "/ca.pem"},
		{"bob bobby", "read ", "/ca.pem, then stopped"},
		{"b.o-b_1", "file://", "//home/" + "bobby/x"},
		// Found by a run on 2026-12-23: a digit as the name, and a second account
		// after it, whose pseudonym has a digit of its own.
		{"2", "0 0", "//home/" + "x"},
		{"\u017a\u00f3\u0142w", "https://api.example/x?y=", "/"},
		{"bob", "C://", "/\x00"},
	} {
		f.Add(s.name, s.before, s.after)
	}
	f.Fuzz(func(t *testing.T, name, before, after string) {
		if !isAccountName(name) || !strings.HasPrefix(after, "/") {
			return
		}
		// What stands in the text for a reason of its own proves nothing when
		// it is found.
		if strings.Contains(before, name) || strings.Contains(after, name) {
			return
		}
		for _, home := range []string{" /home/", " C:/Users/"} {
			// And neither does what masking puts there itself, which is what the
			// control holds. ITS ACCOUNT IS ONE NO INPUT HAS: a control named as
			// the second account in the text was holds [name-1] alone, and the
			// account "2" was then found in the [name-2] of the other.
			control := New(Everything).Text(before + home + controlAccount + after)
			if strings.Contains(control, name) {
				continue
			}
			if got := New(Everything).Text(before + home + name + after); strings.Contains(got, name) {
				t.Fatalf("the account %q stands in %q", name, got)
			}
		}
	})
}

// isAccountName is what this rule promises to find: a name an account can have.
func isAccountName(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\\/\"[]:;|=,+*?<>`\r\n\t") &&
		!nobody[strings.ToLower(s)]
}
