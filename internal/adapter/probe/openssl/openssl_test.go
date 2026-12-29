package openssl

import "testing"

func TestWhatOpensslSaysAboutItself(t *testing.T) {
	for _, c := range []struct {
		name, printed string
		want          build
		// stores says it can use the stores of Windows.
		stores bool
	}{
		{"a current release", modern + "\n" + sslFolder + "\n",
			build{name: "OpenSSL", major: 4, minor: 1, folder: "/etc/ssl"}, true},
		{"line ends of Windows", "OpenSSL 3.2.0 23 Nov 2023\r\nOPENSSLDIR: \"C:\\SSL\"\r\n",
			build{name: "OpenSSL", major: 3, minor: 2, folder: `C:\SSL`}, true},
		{"one before the stores of Windows", "OpenSSL 3.1.4 24 Oct 2023\nOPENSSLDIR: \"/x\"\n",
			build{name: "OpenSSL", major: 3, minor: 1, folder: "/x"}, false},
		{"a release with a letter", "OpenSSL 1.1.1k  FIPS 25 Mar 2021\nOPENSSLDIR: \"/etc/pki/tls\"\n",
			build{name: "OpenSSL", major: 1, minor: 1, folder: "/etc/pki/tls"}, false},
		{"a build that names no folder", "OpenSSL 3.5.0 8 Apr 2025\nOPENSSLDIR: N/A\n",
			build{name: "OpenSSL", major: 3, minor: 5}, true},
		{"a number nobody can read", "OpenSSL latest\nOPENSSLDIR: \"/x\"\n", build{name: "OpenSSL", folder: "/x"}, false},
		{"one word", "OpenSSL\n", build{}, false},
		{"nothing", "", build{}, false},
	} {
		c.want.path = "openssl"
		if got := identityOf("openssl", c.printed); got != c.want {
			t.Errorf("%s: read as %+v, want %+v", c.name, got, c.want)
		}
		if got := c.want.readsWindowsStores("windows"); got != c.stores {
			t.Errorf("%s: using the stores of Windows is %v, want %v", c.name, got, c.stores)
		}
		if c.want.readsWindowsStores("linux") {
			t.Errorf("%s: there are no stores of Windows on Linux", c.name)
		}
	}
}

// The six copies of openssl probe S52 found on one Windows machine.
func TestAFolderInsideAnInstallationIsFoundFromTheProgram(t *testing.T) {
	for _, c := range []struct{ folder, program, want string }{
		{"/ucrt64/etc/ssl", `C:\Program Files\Git\ucrt64\bin\openssl.exe`, `C:\Program Files\Git\ucrt64\etc\ssl\cert.pem`},
		{"/usr/ssl", `C:\Program Files\Git\usr\bin\openssl.exe`, `C:\Program Files\Git\usr\ssl\cert.pem`},
		{"/usr/ssl", `C:\Ruby40-x64\msys64\usr\bin\openssl.exe`, `C:\Ruby40-x64\msys64\usr\ssl\cert.pem`},
		{"/etc/pki/tls", `C:\tools\cygwin\bin\openssl.exe`, `C:\tools\cygwin\etc\pki\tls\cert.pem`},
		{"/UCRT64/etc/ssl", `C:\msys64\ucrt64\bin\openssl.exe`, `C:\msys64\UCRT64\etc\ssl\cert.pem`},
		{`C:\Program Files\Common Files\SSL`, `C:\Program Files\OpenSSL\bin\openssl.exe`,
			`C:\Program Files\Common Files\SSL\cert.pem`},
		{"D:/ssl/", `C:\x\openssl.exe`, `D:\ssl\cert.pem`},
	} {
		if got := within(onWindows(c.folder, c.program), "cert.pem", "windows"); got != c.want {
			t.Errorf("%s, which prints %s, reads %s, want %s", c.program, c.folder, got, c.want)
		}
	}
	if got := within("/etc/ssl", "certs", "linux"); got != "/etc/ssl/certs" {
		t.Errorf("a folder on Linux is written %s", got)
	}
}
