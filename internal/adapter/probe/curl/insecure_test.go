package curl

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// THE CHECK IS OFF FOR CERTAIN ONLY WHERE curl 7 AND curl 8 AGREE - ADR169.
// curl 8 ends the file at a line it cannot use and curl 7 passes over it, so
// insecure counts only before every line this program does not read, and only
// with nothing after it turning the check back on. Each uncertain row is the
// twin of a certain one, so a rule that merely looked for the word would fail
// here.
func TestInsecureIsCertainOnlyWhereBothCurlsAgree(t *testing.T) {
	for _, c := range []struct {
		name    string
		file    string
		line    int
		certain bool
	}{
		{"the long name alone", "insecure\n", 1, true},
		{"the short form", "-k", 1, true},
		{"the dashed long form with CRLF", "--insecure\r\n", 1, true},
		{"after a comment and a blank line, before other options", "# mine\n\n  insecure\n--silent\n", 3, true},
		{"an empty value after a separator", "insecure =\ninsecure:\n", 1, true},
		{"switched off, on and off again", "insecure\nno-insecure\ninsecure\n", 3, true},
		{"a line holding only the CR of a CRLF ending", "insecure\r\n\r\n--silent\r\n", 1, true},
		{"a lone double dash after it, which names no option", "insecure\n--\n", 1, true},
		{"after a short option this program does not read", "-v\ninsecure\n", 2, false},
		{"after a line this program does not read", "silent\ninsecure\n", 2, false},
		{"turned back on", "insecure\nno-insecure\n", 2, false},
		{"another set of options after it", "insecure\nnext\n", 1, false},
		{"another file read after it", "insecure\nconfig = more.txt\n", 1, false},
		{"another file read with -K", "-K more.txt\ninsecure\n", 2, false},
		{"a value given to the switch", "insecure = 1\n", 1, false},
		{"a value in the dashed form", "--insecure=yes\n", 1, false},
		{"a separator is a value after a dash", "-k =\n", 1, false},
		{"k inside a cluster", "-sk\n", 1, false},
		{"a name curl 7 took for insecure", "insec\n", 1, false},
		{"a comment after the switch is a value", "insecure # mine\n", 1, false},
		{"expanded", "expand-insecure\n", 1, false},
		{"another case is another name", "Insecure\n", 0, false},
		{"a comment", "#insecure\n", 0, false},
		{"nothing", "", 0, false},
		{"a NUL splits lines elsewhere", "insecure\x00\n", 0, false},
		{"Ctrl-Z ends a text file on Windows", "\x1a\ninsecure\n", 2, false},
		{"larger than this program reads", "insecure\n#" + strings.Repeat("x", configLimit) + "\n", 1, false},
	} {
		line, certain := insecureLine([]byte(c.file))
		if line != c.line || certain != c.certain {
			t.Errorf("%s: line %d certain %v, want line %d certain %v", c.name, line, certain, c.line, c.certain)
		}
	}
}

// THE ROW SAYS WHAT THE FILE SAYS - ADR169. Certain: no verdict, the setting
// and the file named. Uncertain: today's sentence, with the line that said
// insecure. A file that could not be read: today's sentence alone.
func TestAConfigurationFileThatSwitchesTheCheckOffIsNamed(t *testing.T) {
	profile := hostSpelling(`C:\Users\jdoe`)
	curlrc := filepath.Join(profile, ".curlrc")
	rowFor := func(source func(string) (io.ReadCloser, error)) report.TrustStore {
		return storeFor(context.Background(), probe.Ports{Run: versionSaying(schannelLine), Source: source},
			noFiles, Install{Path: system32Curl}, [][]byte{leafNaming(t, nil, nil)},
			Environment{Homes: map[string]string{"USERPROFILE": profile}}, atNoon())
	}
	holding := func(content string) func(string) (io.ReadCloser, error) {
		reads := 0
		return func(path string) (io.ReadCloser, error) {
			if !strings.EqualFold(filepath.Clean(path), filepath.Clean(curlrc)) {
				return nil, errors.New("no such file")
			}
			if reads++; reads > 1 && content == "unreadable" {
				return nil, errors.New("gone")
			}
			return io.NopCloser(strings.NewReader(content)), nil
		}
	}

	store := rowFor(holding("insecure\n"))
	want := &report.VerificationOff{Setting: "insecure", File: curlrc}
	if store.TrustsPresentedChain != nil || store.DefersTo != nil || !reflect.DeepEqual(store.VerificationOff, want) ||
		!strings.Contains(store.NotAssessed, "line 1 of "+curlrc+" switches curl's certificate check off") {
		t.Errorf("a file that switches the check off: %+v", store)
	}
	row := report.Finding{Kind: report.FindingTrustStore, Summary: "curl", Source: report.SourceDetected, TrustStore: &store}
	if broken := row.Breach(); broken != "" {
		t.Errorf("the row breaks the contract: %s", broken)
	}

	store = rowFor(holding("silent\ninsecure\n"))
	if store.VerificationOff != nil || !strings.Contains(store.NotAssessed, "this program does not read it beyond line 2") {
		t.Errorf("an uncertain file: %+v", store)
	}
	store = rowFor(holding("unreadable"))
	if store.VerificationOff != nil || !strings.HasSuffix(store.NotAssessed, "this program does not read it") {
		t.Errorf("a file that could not be read: %+v", store)
	}
}
