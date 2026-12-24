//go:build cgo

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"

	"github.com/donislawdev/certdoctor/internal/gui/look"
	"github.com/donislawdev/certdoctor/internal/gui/settings"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

func environment(name string) string { return os.Getenv(name) }

// TestTheSettingsFileIsReadBackAsItWasWritten - over a real folder: none at
// first, then what was written, then a file too long told apart by its first
// bytes past the limit without the rest of it being read.
func TestTheSettingsFileIsReadBackAsItWasWritten(t *testing.T) {
	f := settingsFile{filepath.Join(t.TempDir(), settings.File)}
	if _, err := f.Read(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no file reads as %v, want fs.ErrNotExist", err)
	}
	keep := settings.Open(f, "")
	keep.Language, keep.Text = words.Polish, 130
	keep.Chose()
	if !keep.Save() {
		_, why := keep.Wrong()
		t.Fatalf("the settings were not saved: %s", why)
	}
	if again := settings.Open(f, ""); again.Language != words.Polish || again.Text != 130 || again.At() != f.path {
		t.Errorf("the settings came back as %+v from %s", again.Settings, again.At())
	}
	if err := os.WriteFile(f.path, bytes.Repeat([]byte(" "), 4*settings.MaxFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := f.Read(); err != nil || len(data) != settings.MaxFile+1 {
		t.Errorf("of a file %d long %d bytes were read (%v)", 4*settings.MaxFile, len(data), err)
	}
}

// TestAWindowStartsWithWhatWasChosen - the language, the scale of the text and
// the size of the window, from the file in the folder of the program.
func TestAWindowStartsWithWhatWasChosen(t *testing.T) {
	inEnglishAfter(t)
	t.Setenv(scaleVariable, "")
	a := test.NewTempApp(t)
	a.Settings().SetTheme(look.Theme())
	kept := settings.Default()
	kept.Language, kept.Text, kept.Size = words.Polish, 120, settings.Size{Width: 1111, Height: 777}
	s := setup{keep: settings.Open(&inMemory{data: encoded(t, kept)}, ""), system: words.English, scale: scaleFound()}
	if s.language() != words.Polish {
		t.Errorf("the window speaks %q, and Polish was chosen", s.language())
	}
	w := test.NewTempWindow(t, nil)
	w.SetPadded(false)
	s.place(w)
	if got := w.Canvas().Size(); got != fyne.NewSize(1111, 777) {
		t.Errorf("the window opens %v, closed at 1111 x 777", got)
	}
	s.keep.KeepsSize(false)
	s.place(w)
	if got, want := w.Canvas().Size(), s.scale.within(fyne.NewSize(look.WindowWidth, look.WindowHeight), 120); got != want {
		t.Errorf("a window whose size is not kept opens %v, want %v", got, want)
	}
	s.keep.Language = ""
	if s.language() != words.English {
		t.Errorf("following an English system the window speaks %q", s.language())
	}

	var said bytes.Buffer
	second := setUp(a, true, &said)
	if !second.software || second.keep == nil || second.keep.At() != settingsFileOf(a).path || said.Len() != 0 {
		t.Errorf("the program starts with %+v, saying %q", second, said.String())
	}
}

// encoded is s as the file holds it.
func encoded(t *testing.T, s settings.Settings) []byte {
	t.Helper()
	data, err := settings.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestTheSecondProcessIsHandedNoScaleOfOurs - and one the person set reaches
// it as they set it.
func TestTheSecondProcessIsHandedNoScaleOfOurs(t *testing.T) {
	test.NewTempApp(t)
	for name, c := range map[string]struct {
		theirs         string
		handed, answer string
	}{
		"ours":   {"", "1.300", ""},
		"theirs": {"1.25", "1.25", "1.25"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(scaleVariable, c.theirs)
			s := scaleFound()
			s.set(130)
			if got := environment(scaleVariable); got != c.handed {
				t.Fatalf("this process draws at %q, want %q", got, c.handed)
			}
			var handed string
			code, err := s.handingBack(func() (int, error) {
				handed = environment(scaleVariable)
				return 3, nil
			})()
			if handed != c.answer || code != 3 || err != nil {
				t.Errorf("the second process is handed %q and answers %d, %v", handed, code, err)
			}
		})
	}
}
