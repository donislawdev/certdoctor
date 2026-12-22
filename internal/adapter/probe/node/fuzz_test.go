package node

import (
	"slices"
	"strings"
	"testing"
)

// FuzzAPackageManagersSettingsAreReadOrRefused reads the settings files of npm,
// yarn and pnpm, each in the shape its manager reads.
//
// What it holds: a file is read or refused in words, a value handed on is for a
// key that was asked for, and a value naming no variable comes through as it was
// written - a path changed on the way would send this program to another file.
func FuzzAPackageManagersSettingsAreReadOrRefused(f *testing.F) {
	for _, seed := range []string{
		"cafile=/etc/corp ca.pem\nstrict-ssl = false\n; note\n[section]\ncafile=no\n",
		"ca[]=one\nca[]=two\nca=three\n__proto__=x\n", "\"cafile\" \"/a \\\" b\"\ncafile: /a # c\nstrict-ssl false\n",
		"cafile: '/a''b' # note\nstrictSsl: false\nca:\n  - |\n    one\n", "httpsCaFilePath: \"C:\\\\ca.pem\"\n",
		"cafile=${HOME}/ca.pem\nca=\\${X}\\\\${Y}${Z?}\n", "'\n'a'='b'\n\"a\"=\"b\n", "\xef\xbb\xbfcafile: x\n", "a: 1\na: 2\n", "\xff", "",
	} {
		f.Add(seed)
	}
	unset := func(string) (string, bool) { return "", false }
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = decodeIni(text)
		asked := []string{"cafile", "ca", "strictSsl"}
		if top, why := topOf("settings.yml", text, asked...); why == "" {
			for _, v := range top.scalars {
				if !slices.Contains(asked, v.key) {
					t.Fatalf("%q answered for %q, which was not asked", text, v.key)
				}
			}
		}
		for _, line := range strings.Split(text, "\n") {
			_, _, _ = nativeLine(line)
			_, _, _ = yarnrcPair(line)
		}
		if out, ok := expand(text, unset); ok && !strings.Contains(text, `\`) && out != text {
			t.Fatalf("%q with no variable set came out as %q", text, out)
		}
	})
}

// FuzzNodeOptionsSplitTheWayNodeSplitsThem splits NODE_OPTIONS.
//
// What it holds: arguments written in quotes, the way Node's own documentation
// writes one with a space in it, come back as they were. An option this program
// split differently from Node would be an option it hands Node wrongly.
func FuzzNodeOptionsSplitTheWayNodeSplitsThem(f *testing.F) {
	for _, seed := range []string{
		"--use-system-ca", "--require \"./a b.js\" --use-openssl-ca", "  --a   --b ", "\"unterminated", "\"ends\\", "\"\"", "a\\ b", "",
	} {
		f.Add(seed)
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	f.Fuzz(func(t *testing.T, options string) {
		args, err := splitOptions(options)
		if err != nil {
			if len(args) > 0 {
				t.Fatalf("%q was refused and still gave %q", options, args)
			}
			return
		}
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = `"` + quote.Replace(arg) + `"`
		}
		again, err := splitOptions(strings.Join(quoted, " "))
		if err != nil || !slices.Equal(args, again) {
			t.Fatalf("%q splits into %q, and the same arguments in quotes into %q (%v)", options, args, again, err)
		}
	})
}
