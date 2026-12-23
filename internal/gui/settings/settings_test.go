package settings

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// option is the option of a switch the window offers.
func option(t *testing.T, name string) request.Option {
	t.Helper()
	for _, o := range request.Offered {
		if o.Switch == name {
			return o
		}
	}
	t.Fatalf("the window offers no --%s", name)
	return request.Option{}
}

// folder is a whole path on the system the test runs on.
func folder(t *testing.T, name string) string {
	t.Helper()
	at, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// everything is settings with nothing left at its default.
func everything(t *testing.T) Settings {
	t.Helper()
	s := Default()
	s.Language, s.Text = words.Polish, 130
	s.Closed(Size{1300, 900})
	s.Type(option(t, "pac-url"), "http://proxy.example/proxy.pac?a=1&b=2")
	s.Type(option(t, "timeout"), " 120 ")
	s.Type(option(t, "probe-timeout"), "0.5")
	s.Tick(option(t, "redact"), true)
	s.SaveTo(folder(t, "reports"))
	s.SavedTo(folder(t, "last"))
	s.KeepsAddresses(true)
	s.Diagnosed("https://one.example")
	s.Diagnosed("https://two.example:8443/path")
	return s
}

// TestWhatIsKeptComesBack - every setting, from the file it was written to.
// The second half says that everything() leaves none out: a field compared at
// its default would pass whether or not it is written.
func TestWhatIsKeptComesBack(t *testing.T) {
	want := everything(t)
	data, err := Encode(want)
	if err != nil {
		t.Fatal(err)
	}
	got, refused, err := Decode(data)
	if err != nil || len(refused) != 0 {
		t.Fatalf("what the window wrote is refused: %v, %q\n%s", err, refused, data)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read back\n%+v\nwant\n%+v", got, want)
	}
	if !strings.Contains(string(data), "a=1&b=2") {
		t.Errorf("an address is not written as it reads:\n%s", data)
	}
	kept, usual := reflect.ValueOf(want), reflect.ValueOf(Default())
	for i := range kept.NumField() {
		name := kept.Type().Field(i).Name
		// The window keeps its size unless told not to, and there is no size
		// to compare with that turned off.
		if name != "KeepSize" && reflect.DeepEqual(kept.Field(i).Interface(), usual.Field(i).Interface()) {
			t.Errorf("%s is at its default, so this test does not see whether it is kept", name)
		}
	}
	for _, f := range fields {
		if string(f.written(want)) == string(f.written(Default())) && f.name != "keep_window_size" {
			t.Errorf("%s is at its default, so this test does not see whether it is written", f.name)
		}
	}
}

// TestTheDefaultsAreAFileOfTheirOwn - a window nobody changed anything in
// writes a file it takes, with an empty list for no addresses.
func TestTheDefaultsAreAFileOfTheirOwn(t *testing.T) {
	data, err := Encode(Default())
	if err != nil {
		t.Fatal(err)
	}
	got, refused, err := Decode(data)
	if err != nil || len(refused) != 0 {
		t.Fatalf("the defaults are refused: %v, %q\n%s", err, refused, data)
	}
	if again, _ := Encode(got); string(again) != string(data) {
		t.Errorf("read and written again the file is\n%s\nand was\n%s", again, data)
	}
}

// TestADamagedFileCostsOnlyWhatIsWrongInIt - a value of the wrong kind or out
// of its range is named and left at its default, the rest are taken, and a
// file that is no settings at all gives the defaults with the reason.
func TestADamagedFileCostsOnlyWhatIsWrongInIt(t *testing.T) {
	const good = `"language": "pl", `
	for value, name := range map[string]string{
		`"text_percent": 115`:                                                "text_percent",
		`"text_percent": "120"`:                                              "text_percent",
		`"text_percent": null`:                                               "text_percent",
		`"text_percent": 1e400`:                                              "text_percent",
		`"keep_window_size": 1`:                                              "keep_window_size",
		`"window_size": {"width": -1, "height": 5}`:                          "window_size",
		`"window_size": {"width": 99999, "height": 5}`:                       "window_size",
		`"window_size": [1000, 640]`:                                         "window_size",
		`"start_with.timeout": "1,5"`:                                        "start_with.timeout",
		`"start_with.timeout": 60`:                                           "start_with.timeout",
		`"start_with.pac-url": "http://user:pw@host/x"`:                      "start_with.pac-url",
		`"start_with.redact": "yes"`:                                         "start_with.redact",
		`"report_folder": "reports"`:                                         "report_folder",
		`"last_folder": ".."`:                                                "last_folder",
		`"addresses": ["https://a.example/path"]`:                            "addresses",
		`"addresses": ["https://user:pw@a.example"]`:                         "addresses",
		`"addresses": [""]`:                                                  "addresses",
		`"addresses": "https://a.example"`:                                   "addresses",
		`"addresses": [` + strings.Repeat(`"http://a",`, 10) + `"http://a"]`: "addresses",
	} {
		s, refused, err := Decode([]byte(`{"version": 1, ` + good + value + `}`))
		if err != nil || !slices.Equal(refused, []string{name}) {
			t.Errorf("%s: refused %q (%v), want %q", value, refused, err, name)
		}
		want := Default()
		want.Language = words.Polish
		if !reflect.DeepEqual(s, want) {
			t.Errorf("%s: read as %+v, want the defaults with Polish", value, s)
		}
	}
	// A language the window lost, and a name it never had.
	if _, refused, err := Decode([]byte(`{"version": 1, "language": "xx", "colour": "red"}`)); err != nil || !slices.Equal(refused, []string{"language"}) {
		t.Errorf("a language there is not: refused %q, %v", refused, err)
	}
	for data, want := range map[string]error{
		strings.Repeat(" ", MaxFile) + `{"version": 1}`: ErrNotSettings,
		"": ErrNotSettings, "{": ErrNotSettings, "[]": ErrNotSettings, "null": ErrNotSettings, "{}": ErrNotSettings,
		`{"version": "1"}`: ErrNotSettings, `{"version": 0}`: ErrNotSettings, `{"version": 1} {}`: ErrNotSettings,
		`{"version": 2, "language": "pl"}`: ErrNewer,
	} {
		if s, refused, err := Decode([]byte(data)); !errors.Is(err, want) || refused != nil || !reflect.DeepEqual(s, Default()) {
			t.Errorf("%q: %+v, %q, %v - want the defaults and %v", data, s, refused, err, want)
		}
	}
	// An editor's byte order mark is no damage.
	if s, _, err := Decode(slices.Concat(byteOrderMark, []byte(`{"version": 1, "language": "pl"}`))); err != nil || s.Language != words.Polish {
		t.Errorf("a file with a byte order mark: %v, language %q", err, s.Language)
	}
}

// TestAListNoLongerKeptIsNotReadBack - turned off by hand in the file, or by
// another window while this one added to it.
func TestAListNoLongerKeptIsNotReadBack(t *testing.T) {
	s, refused, err := Decode([]byte(`{"version": 1, "keep_addresses": false, "addresses": ["https://a.example"],
		"keep_window_size": false, "window_size": {"width": 1200, "height": 800}}`))
	if err != nil || len(refused) != 0 || s.Addresses != nil || s.Size != (Size{}) {
		t.Errorf("read %+v, %q, %v - want no address and no size", s, refused, err)
	}
	before := Default()
	before.KeepsAddresses(true)
	theirs := before.Clone()
	theirs.Diagnosed("https://a.example")
	mine := before.Clone()
	mine.KeepsAddresses(false)
	if merged := Merge(mine, before, theirs); merged.KeepAddresses || merged.Addresses != nil {
		t.Errorf("an address stays in the file after keeping them was turned off: %+v", merged)
	}
}

// TestAPasswordIsNeverKept - as an address is typed letter by letter, what is
// kept never holds a piece of a password that is not a number, and once the @
// is there nothing at all.
func TestAPasswordIsNeverKept(t *testing.T) {
	pac := option(t, "pac-url")
	for _, address := range []string{
		"http://user:secret@proxy.example/p.pac", "user:secret@proxy.example", "http://user:se/cret@proxy.example",
		"http://user:1234@proxy.example/p.pac", `http://user:secret\@proxy.example`, "//user:secret@proxy.example",
	} {
		s := Default()
		for i := range address {
			s.Type(pac, address[:i+1])
			if kept := s.Typed["pac-url"]; strings.Contains(kept, ":s") || strings.Contains(kept, "@") {
				t.Errorf("%q typed as far as %q keeps %q", address, address[:i+1], kept)
			}
		}
		if refused := s.Type(pac, address); refused != MayHoldPassword || len(s.Typed) != 0 {
			t.Errorf("%q is answered %d and leaves %q", address, refused, s.Typed)
		}
	}
	for address, want := range map[string]string{
		"https://user:secret@a.example/x":  "https://a.example",
		"https://user:12/secret@a.example": "",
		"https://user:12?secret@a.example": "",
		"https://a.example/#user@b":        "",
	} {
		if got := origin(address); got != want {
			t.Errorf("%q is remembered as %q, want %q", address, got, want)
		}
	}
}

// TestADefaultOfAnOption - what may be one, and that a refused one leaves
// none.
func TestADefaultOfAnOption(t *testing.T) {
	long := "http://proxy.example/" + strings.Repeat("a", maxLine)
	for _, c := range []struct {
		option, typed, kept string
		refused             Refusal
	}{
		{"timeout", "0", "0", Kept}, {"timeout", " 90.5 ", "90.5", Kept}, {"timeout", "", "", Kept}, {"timeout", "  ", "", Kept},
		{"timeout", "86400", "86400", Kept}, {"timeout", "86401", "", NotSeconds}, {"timeout", "0.0001", "", NotSeconds},
		{"timeout", "-1", "", NotSeconds}, {"timeout", "1,5", "", NotSeconds}, {"timeout", "NaN", "", NotSeconds},
		{"timeout", "a minute", "", NotSeconds}, {"timeout", "Inf", "", NotSeconds},
		{"pac-url", "http://proxy.example/p.pac", "http://proxy.example/p.pac", Kept},
		{"pac-url", "http://proxy.example:port/p.pac", "", NotAddress}, {"pac-url", long, "", TooLong},
		{"pac-url", "http://proxy.example/" + string(rune(7)), "", TooLong}, {"pac-url", "a" + string([]byte{0xff}), "", TooLong},
	} {
		o, s := option(t, c.option), Default()
		s.Typed[c.option] = "what was there before"
		if got := s.Type(o, c.typed); got != c.refused || s.Typed[c.option] != c.kept {
			t.Errorf("--%s %.40q: answered %d and keeps %q, want %d and %q", c.option, c.typed, got, s.Typed[c.option], c.refused, c.kept)
		}
	}
	s := Default()
	redact := option(t, "redact")
	s.Tick(redact, true)
	if args := s.Start().Args(); !slices.Contains(args, "--redact") {
		t.Errorf("a ticked option starts a run as %q", args)
	}
	s.Tick(redact, false)
	if len(s.Ticked) != 0 {
		t.Errorf("an option no longer ticked stays as %v", s.Ticked)
	}
}

// TestEveryRefusalSaysWhy - and what is kept says nothing.
func TestEveryRefusalSaysWhy(t *testing.T) {
	said := map[string]Refusal{}
	for r := Kept + 1; r <= NotWhole; r++ {
		sentence := r.Sentence()
		if other, twice := said[sentence]; sentence == "" || twice || strings.Contains(sentence, "%!") {
			t.Errorf("refusal %d says %q, as %d does or in a way nobody can read", r, sentence, other)
		}
		said[sentence] = r
	}
	if Kept.Sentence() != "" || (NotWhole+1).Sentence() != "" {
		t.Error("something is said about a value that is kept, or a refusal is missing from this test")
	}
}

// TestTheFolderReportsAreSavedIn - the one chosen before the last one, and a
// refused one leaves neither in its place.
func TestTheFolderReportsAreSavedIn(t *testing.T) {
	s := Default()
	if s.SaveFolder() != "" {
		t.Errorf("a new window saves in %q", s.SaveFolder())
	}
	last, chosen := folder(t, "last"), folder(t, "chosen")
	s.SavedTo(last)
	if s.SaveFolder() != last {
		t.Errorf("after a file was saved to %q the next is offered in %q", last, s.SaveFolder())
	}
	if r := s.SaveTo(" " + chosen + " "); r != Kept || s.SaveFolder() != chosen {
		t.Errorf("the folder chosen is answered %d and the next file offered in %q", r, s.SaveFolder())
	}
	for typed, want := range map[string]Refusal{"reports": NotWhole, chosen + strings.Repeat("a", maxLine): TooLong, "": Kept} {
		s.Folder = chosen
		if r := s.SaveTo(typed); r != want || s.Folder != "" {
			t.Errorf("%.20q is answered %d and leaves %q, want %d and nothing", typed, r, s.Folder, want)
		}
	}
	if s.SavedTo("not whole"); s.LastFolder != "" {
		t.Errorf("a folder that is no whole path is remembered as %q", s.LastFolder)
	}
}

// TestTheAddressesDiagnosed - kept only when asked for, by scheme, host and
// port alone, each once, the newest first and ten at most.
func TestTheAddressesDiagnosed(t *testing.T) {
	s := Default()
	if s.Diagnosed("https://a.example") || s.Addresses != nil {
		t.Fatalf("a window nobody asked to keep addresses keeps %q", s.Addresses)
	}
	s.KeepsAddresses(true)
	for typed, want := range map[string]string{
		" HTTPS://A.Example:8443/x?token=1#y ": "https://a.example:8443", "http://10.0.0.1/": "http://10.0.0.1",
		"https://[2001:DB8::1]:444/": "https://[2001:db8::1]:444", "ftp://a.example": "", "a.example": "", "": "",
		"https://": "", "https://a b": "", "https://[fe80::1%25eth0]/": "", "https://a.example:port": "",
		"https://" + strings.Repeat("a", maxLine): "",
	} {
		if got := origin(typed); got != want {
			t.Errorf("%.40q is remembered as %q, want %q", typed, got, want)
		}
	}
	for i := range 12 {
		if !s.Diagnosed("https://h" + string(rune('a'+i)) + ".example/path") {
			t.Fatalf("address %d is not remembered", i)
		}
	}
	if len(s.Addresses) != MaxAddresses || s.Addresses[0] != "https://hl.example" || s.Addresses[9] != "https://hc.example" {
		t.Errorf("twelve addresses leave %q", s.Addresses)
	}
	if s.Diagnosed("https://HL.example") || !s.Diagnosed("https://hc.example") || s.Addresses[0] != "https://hc.example" || len(s.Addresses) != MaxAddresses {
		t.Errorf("an address diagnosed again leaves %q", s.Addresses)
	}
	if s.KeepsAddresses(false); s.Addresses != nil {
		t.Errorf("no longer kept, the addresses are still %q", s.Addresses)
	}
}

// TestForgetErasesWhatWasRememberedAndNothingChosen.
func TestForgetErasesWhatWasRememberedAndNothingChosen(t *testing.T) {
	s := everything(t)
	if !s.Remembers() {
		t.Fatal("there is nothing to forget")
	}
	want := s.Clone()
	want.Addresses, want.LastFolder, want.Size = nil, "", Size{}
	if s.Forget(); s.Remembers() || !reflect.DeepEqual(s, want) {
		t.Errorf("after Forget\n%+v\nwant\n%+v", s, want)
	}
}

// TestTheSizeOfTheWindow - kept while it is asked for, and only one a window
// can have.
func TestTheSizeOfTheWindow(t *testing.T) {
	s := Default()
	for _, none := range []Size{{}, {0, 640}, {1000, -1}, {maxSide + 1, 640}, {1000, maxSide + 1}} {
		if s.Closed(none); s.Size != (Size{}) {
			t.Errorf("a window closed at %v is remembered as %v", none, s.Size)
		}
	}
	if s.Closed(Size{1100, 700}); s.Size != (Size{1100, 700}) {
		t.Errorf("a window closed at 1100 by 700 is remembered as %v", s.Size)
	}
	s.KeepsSize(false)
	if s.Closed(Size{1200, 700}); s.Size != (Size{}) {
		t.Errorf("with its size no longer kept the window remembers %v", s.Size)
	}
}

// TestTwoWindowsKeepWhatWasChangedInEach - the one written last does not put
// back what the other changed, and what both changed is as the last says.
func TestTwoWindowsKeepWhatWasChangedInEach(t *testing.T) {
	before := everything(t)
	theirs, mine := before.Clone(), before.Clone()
	theirs.Text, theirs.Language = 150, words.English
	theirs.Type(option(t, "timeout"), "300")
	mine.Language = ""
	mine.Tick(option(t, "redact"), false)
	mine.Type(option(t, "pac-url"), "")
	merged := Merge(mine, before, theirs)
	want := before.Clone()
	want.Text, want.Language = 150, ""
	want.Type(option(t, "timeout"), "300")
	want.Tick(option(t, "redact"), false)
	want.Type(option(t, "pac-url"), "")
	if !reflect.DeepEqual(merged, want) {
		t.Errorf("merged\n%+v\nwant\n%+v", merged, want)
	}
	if Same(mine, before) || !Same(mine, mine.Clone()) {
		t.Error("two windows' settings are told apart wrongly")
	}
}

// TestTheLanguageOfTheWindow - the one chosen, or the system's.
func TestTheLanguageOfTheWindow(t *testing.T) {
	s := Default()
	if s.Speaks("pl-PL") != words.Polish || s.Speaks("de") != words.English {
		t.Error("a window with no language chosen does not speak the system's")
	}
	if s.Language = words.English; s.Speaks("pl-PL") != words.English {
		t.Error("a window told English speaks the system's Polish")
	}
}

// TestTheFileStaysUnderWhatIsRead - with every setting as long as it can be.
func TestTheFileStaysUnderWhatIsRead(t *testing.T) {
	s := everything(t)
	root := folder(t, string(filepath.Separator))
	s.Folder, s.LastFolder = root+strings.Repeat("a", maxLine-len(root)), root+strings.Repeat("b", maxLine-len(root))
	for _, o := range request.Offered {
		if o.Control() == request.Line {
			s.Typed[o.Switch] = strings.Repeat("a", maxLine)
		}
	}
	s.Addresses = nil
	for i := range MaxAddresses {
		s.Diagnosed("https://" + strings.Repeat(string(rune('a'+i)), maxLine-len("https://")))
	}
	data, err := Encode(s)
	if err != nil || len(s.Addresses) != MaxAddresses || len(data) > MaxFile {
		t.Errorf("the longest file is %d bytes with %d addresses (%v), and %d are read", len(data), len(s.Addresses), err, MaxFile)
	}
	if _, refused, err := Decode(data); err != nil || len(refused) != 0 {
		t.Errorf("the longest file is refused: %q, %v", refused, err)
	}
}

// FuzzTheFileIsReadWithoutTrust - whatever is in the file, reading it ends,
// and what comes out of it is settings the window would have kept itself: it
// is written and read back the same, nothing refused.
func FuzzTheFileIsReadWithoutTrust(f *testing.F) {
	seeds, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil || len(seeds) == 0 {
		f.Fatalf("no seeds: %v", err)
	}
	for _, path := range seeds {
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, "https://a.example/x")
	}
	f.Fuzz(func(t *testing.T, data []byte, address string) {
		s, _, _ := Decode(data)
		s.Diagnosed(address)
		written, err := Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		again, refused, err := Decode(written)
		if err != nil || len(refused) != 0 {
			t.Fatalf("what was read is refused when written: %v, %q\n%s", err, refused, written)
		}
		if twice, _ := Encode(again); string(twice) != string(written) {
			t.Fatalf("written twice\n%s\nand\n%s", written, twice)
		}
		if strings.Contains(strings.Join(s.Addresses, " "), "@") {
			t.Fatalf("an address kept holds an @: %q", s.Addresses)
		}
	})
}
