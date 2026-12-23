package settings

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// memory is a file kept in memory: what it holds, nothing for no file, and
// what stands in the way of reading or writing it.
type memory struct {
	data              []byte
	unreadable, taken error
	writes            int
}

func (m *memory) Path() string { return "the file" }

func (m *memory) Read() ([]byte, error) {
	switch {
	case m.unreadable != nil:
		return nil, m.unreadable
	case m.data == nil:
		return nil, fs.ErrNotExist
	}
	return m.data, nil
}

func (m *memory) Write(data []byte) error {
	if m.taken != nil {
		return m.taken
	}
	m.data = data
	m.writes++
	return nil
}

// holding is a file with s in it.
func holding(t *testing.T, s Settings) *memory {
	t.Helper()
	data, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	return &memory{data: data}
}

// held is what a file holds.
func (m *memory) held(t *testing.T) Settings {
	t.Helper()
	s, refused, err := Decode(m.data)
	if err != nil || len(refused) != 0 {
		t.Fatalf("the file holds %q: %v, %q", m.data, err, refused)
	}
	return s
}

// TestAFirstStartWritesNothingUntilThereIsSomethingToKeep.
func TestAFirstStartWritesNothingUntilThereIsSomethingToKeep(t *testing.T) {
	file := &memory{}
	k := Open(file, "")
	if !k.Save() || file.writes != 0 {
		t.Errorf("a window nobody touched wrote its file %d time(s)", file.writes)
	}
	if title, sentence := k.Wrong(); title != "" || sentence != "" {
		t.Errorf("a first start says %q: %q", title, sentence)
	}
	k.Closed(Size{1100, 700})
	first, second := k.Save(), k.Save()
	if !first || !second || file.writes != 1 || file.held(t).Size != (Size{1100, 700}) {
		t.Errorf("after the window was closed once the file was written %d time(s) and holds %s", file.writes, file.data)
	}
	if k.At() != "the file" {
		t.Errorf("the settings are said to be in %q", k.At())
	}
}

// TestTheFolderKeptBeforeThereWasAFileIsTakenOver - once, and only where
// there is no file.
func TestTheFolderKeptBeforeThereWasAFileIsTakenOver(t *testing.T) {
	last := folder(t, "last")
	file := &memory{}
	k := Open(file, last)
	if k.SaveFolder() != last || !k.Save() || file.held(t).LastFolder != last {
		t.Errorf("the folder is %q and the file holds %s", k.SaveFolder(), file.data)
	}
	if again := Open(holding(t, Default()), last); again.LastFolder != "" {
		t.Errorf("a window with a file of its own takes over %q", again.LastFolder)
	}
}

// TestAFileThatDoesNotReadIsLeftUntilAPersonChangesSomething - with its
// reason said, in the language of the moment, and gone once it is replaced.
func TestAFileThatDoesNotReadIsLeftUntilAPersonChangesSomething(t *testing.T) {
	for _, c := range []struct {
		file *memory
		says string
	}{
		{&memory{data: []byte("{")}, "What it holds is not settings"},
		{&memory{data: []byte("{"), unreadable: errors.New("open the file: Access is denied.")}, "Open the file: Access is denied. The window"},
	} {
		k := Open(c.file, "")
		title, sentence := k.Wrong()
		if title != words.T(words.SettingsDamaged) || !strings.Contains(sentence, c.says) {
			t.Errorf("the window says %q: %q, want %q in it", title, sentence, c.says)
		}
		k.Closed(Size{1100, 700})
		if k.Save() || c.file.writes != 0 {
			t.Error("the size of the window was written over a file that does not read")
		}
		if err := words.Speak(words.Polish); err != nil {
			t.Fatal(err)
		}
		if polish, _ := k.Wrong(); polish == title || polish == "" {
			t.Errorf("in Polish the window says %q", polish)
		}
		if err := words.Speak(words.English); err != nil {
			t.Fatal(err)
		}
		k.Text = 120
		k.Chose()
		if !k.Save() || c.file.writes != 1 {
			t.Errorf("after a person changed something the file was written %d time(s)", c.file.writes)
		}
		if got := c.file.held(t); got.Text != 120 || got.Size.Width != 1100 {
			t.Errorf("after a person changed something the file holds %s", c.file.data)
		}
		if title, _ := k.Wrong(); title != "" {
			t.Errorf("after the file was replaced the window still says %q", title)
		}
	}
}

// TestSettingsOfANewerWindowAreNeverWrittenOver - neither those found at the
// start nor those written there since.
func TestSettingsOfANewerWindowAreNeverWrittenOver(t *testing.T) {
	const newer = `{"version": 2, "theme": "light"}`
	file := &memory{data: []byte(newer)}
	k := Open(file, "")
	if _, sentence := k.Wrong(); !strings.Contains(sentence, "left as it is") || !strings.Contains(sentence, words.T(words.SettingsNewer)) {
		t.Errorf("the window says %q", sentence)
	}
	k.Text = 120
	k.Chose()
	if k.Save() || string(file.data) != newer {
		t.Errorf("the file holds %s", file.data)
	}

	file = holding(t, Default())
	k = Open(file, "")
	file.data = []byte(newer)
	k.Text = 120
	if k.Save() || string(file.data) != newer {
		t.Errorf("written since the start, the file holds %s", file.data)
	}
}

// TestASettingThatIsNotUsedIsNamed.
func TestASettingThatIsNotUsedIsNamed(t *testing.T) {
	file := &memory{data: []byte(`{"version": 1, "text_percent": 115, "language": "xx"}`)}
	k := Open(file, "")
	title, sentence := k.Wrong()
	if title != words.T(words.SettingsPartly) || !strings.Contains(sentence, "language, text_percent") {
		t.Errorf("the window says %q: %q", title, sentence)
	}
	// Changing nothing writes nothing, so what somebody typed into the file
	// is still there for them to mend.
	if !k.Save() || file.writes != 0 {
		t.Errorf("a window nobody touched wrote its file %d time(s)", file.writes)
	}
}

// TestAFailedSaveIsSaidAndTriedAgain.
func TestAFailedSaveIsSaidAndTriedAgain(t *testing.T) {
	file := &memory{taken: errors.New("writing the file: no space left on device")}
	k := Open(file, "")
	k.Text = 130
	first, second := k.Save(), k.Save()
	if first || second {
		t.Error("a file that was not written counts as written")
	}
	title, sentence := k.Wrong()
	if title != words.T(words.SettingsNotSaved) || !strings.HasPrefix(sentence, "Writing the file: no space left on device. ") {
		t.Errorf("the window says %q: %q", title, sentence)
	}
	file.taken = nil
	if !k.Save() || file.held(t).Text != 130 {
		t.Errorf("tried again, the file holds %s", file.data)
	}
	if title, _ := k.Wrong(); title != "" {
		t.Errorf("once the file is written the window still says %q", title)
	}
}

// TestTwoWindowsOpenAtOnce - each keeps what was changed in it, the list of
// addresses has both windows' and an address forgotten in one is not brought
// back by the other.
func TestTwoWindowsOpenAtOnce(t *testing.T) {
	start := Default()
	start.KeepsAddresses(true)
	start.Diagnosed("https://old.example")
	file := holding(t, start)
	one, two := Open(file, ""), Open(file, "")

	one.Text = 150
	one.Diagnosed("https://one.example")
	one.Save()
	two.Language = words.Polish
	two.Diagnosed("https://two.example")
	two.Save()
	got := file.held(t)
	if got.Text != 150 || got.Language != words.Polish || strings.Join(got.Addresses, " ") != "https://two.example https://one.example https://old.example" {
		t.Errorf("after both windows the file holds %s", file.data)
	}

	one.Forget()
	one.Save()
	two.Closed(Size{1100, 700})
	two.Save()
	two.Diagnosed("https://new.example")
	two.Save()
	if got := file.held(t); strings.Join(got.Addresses, " ") != "https://new.example" || got.Text != 150 {
		t.Errorf("after one window forgot the file holds %s", file.data)
	}
	// A window that saved what it had and changes nothing more puts nothing of
	// its own back over the other's.
	two.Language = ""
	two.Save()
	one.Closed(Size{1200, 800})
	one.Save()
	if got := file.held(t); got.Language != "" || got.Size.Width != 1200 {
		t.Errorf("after both saved again the file holds %s", file.data)
	}
}

// TestAChangeTakenBackAfterAFailedSaveLeavesNothingToSay - nothing is unsaved
// any more, so the window stops saying so, and says again what it found wrong
// with the file at its start, when it did.
func TestAChangeTakenBackAfterAFailedSaveLeavesNothingToSay(t *testing.T) {
	partly := holding(t, Default())
	partly.data = []byte(strings.Replace(string(partly.data), `"text_percent": 100`, `"text_percent": 7`, 1))
	for name, c := range map[string]struct {
		file *memory
		want string
	}{
		"no file":             {&memory{}, ""},
		"a value not used":    {partly, words.T(words.SettingsPartly)},
		"a file not readable": {&memory{data: []byte("{")}, words.T(words.SettingsDamaged)},
	} {
		k := Open(c.file, "")
		if title, _ := k.Wrong(); title != c.want {
			t.Fatalf("%s: at its start the window says %q, want %q", name, title, c.want)
		}
		c.file.taken = errors.New("no space left on device")
		k.Text = 130
		k.Chose()
		k.Save()
		if title, _ := k.Wrong(); title != words.T(words.SettingsNotSaved) {
			t.Errorf("%s: a save that failed is said as %q", name, title)
		}
		k.Text = 100
		k.Save()
		if title, _ := k.Wrong(); title != c.want {
			t.Errorf("%s: with the change taken back the window says %q, want %q", name, title, c.want)
		}
	}
}

// TestTheWindowSaysWhetherItsSettingsWereRead - what the first screen asks
// before it sends a person to Settings.
func TestTheWindowSaysWhetherItsSettingsWereRead(t *testing.T) {
	for name, c := range map[string]struct {
		file *memory
		want bool
	}{
		"no file":        {&memory{}, false},
		"a file that is": {holding(t, Default()), false},
		"a damaged file": {&memory{data: []byte("{")}, true},
	} {
		if got := Open(c.file, "").Unread(); got != c.want {
			t.Errorf("%s: unread %v, want %v", name, got, c.want)
		}
	}
}
