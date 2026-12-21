package guard

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// askTheMacCheck hands an address and a profile name to check_the_mac in
// sign_release.py and returns its exit code and what it said. -B, so that
// importing the script leaves no compiled copy of it in the tree.
func askTheMacCheck(t *testing.T, python, host, profile string) (int, string) {
	t.Helper()
	const ask = "import sys; sys.path.insert(0, sys.argv[1]); import sign_release; " +
		"sign_release.check_the_mac(sys.argv[2], sys.argv[3])"
	scripts := filepath.Join(moduleRoot(t), filepath.Dir(filepath.FromSlash(signingScript)))
	return exitCode(t, exec.Command(python, "-B", "-c", ask, scripts, host, profile))
}

// TestTheSigningScriptRefusesAnAddressSSHWouldReadAsAnOption holds the two
// values sign_release.py passes on to other programs as they were typed. ssh
// takes an address starting with a hyphen for an option, ProxyCommand among
// them, which runs a program, and the profile's name is part of a command line
// the Mac runs. The addresses and names a person really uses are asked as
// well, because a check that refused everything would pass the first half.
func TestTheSigningScriptRefusesAnAddressSSHWouldReadAsAnOption(t *testing.T) {
	python := interpreter(t, "python3", "python")

	for _, c := range []struct{ name, host, profile, says string }{
		{"an option in place of the address", "-oProxyCommand=true", "certdoctor-notary", "not the address of a Mac"},
		{"an address with a space", "user@mac true", "certdoctor-notary", "not the address of a Mac"},
		{"an address ending in a new line", "user@mac\n", "certdoctor-notary", "not the address of a Mac"},
		{"a second command in the profile", "user@mac", "notary; true", "not the name of a notarytool keychain profile"},
		{"an option in place of the profile", "user@mac", "--help", "not the name of a notarytool keychain profile"},
	} {
		if code, out := askTheMacCheck(t, python, c.host, c.profile); code != 1 || !strings.Contains(out, c.says) {
			t.Errorf("%s: the check exited %d, and it has to refuse with 1 and say %q\n%s", c.name, code, c.says, out)
		}
	}
	for _, c := range []struct{ host, profile string }{
		{"user@mac", "certdoctor-notary"},
		{"user@192.0.2.10", "notary_2026"},
		{"signing.example.com", "notary"},
	} {
		if code, out := askTheMacCheck(t, python, c.host, c.profile); code != 0 {
			t.Errorf("%s with %s was refused, exit %d\n%s", c.host, c.profile, code, out)
		}
	}

	// And the script itself asks before it does anything else: the address is
	// refused with no signature, no download and no connection.
	script := exec.Command(python, "-B", filepath.FromSlash(signingScript), "--rehearsal", "1", "--macos-host=-oProxyCommand=true")
	script.Dir = moduleRoot(t)
	if code, out := exitCode(t, script); code != 1 || !strings.Contains(out, "not the address of a Mac") {
		t.Errorf("the signing script exited %d on an address that is an option, and it has to refuse it first\n%s", code, out)
	}
}
