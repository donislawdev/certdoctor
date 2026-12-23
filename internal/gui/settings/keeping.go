package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// Disk is the file the settings are kept in, as the window hands it over.
type Disk interface {
	// Path is where the file is, for a person to find it.
	Path() string
	// Read is what the file holds, or fs.ErrNotExist when there is none. No
	// more of it than MaxFile and a byte has to come back: a longer one is
	// refused whatever it holds.
	Read() ([]byte, error)
	// Write puts data in the file, whole or not at all.
	Write(data []byte) error
}

// Keeping is the settings of one window from its start to its end, and the
// file under them.
type Keeping struct {
	Settings
	disk Disk
	// before is the settings as this window last read or wrote them.
	before Settings
	// found is what was wrong with the file as this window found it, until it
	// writes one of its own, and wrong is what there is to say now.
	found, wrong wrong
	// unread is why the file there could not be read, or nil. While it stands
	// the file is not simply written over (Save).
	unread error
	// chose says a person has changed something since the start.
	chose bool
}

// wrong is what the window has to say about the file, as it is rather than in
// words, so that it is said in the language the window speaks when it is
// shown.
type wrong struct {
	kind trouble
	err  error
	// names are the settings the file holds a value for that is not used.
	names []string
}

type trouble int

const (
	nothingWrong trouble = iota
	notRead
	notUsed
	notSaved
)

// Open reads the settings from disk, or starts with the defaults where there
// is no file yet - and lastFolder, which is where the window kept the folder
// last saved to before it had a file for its settings.
func Open(disk Disk, lastFolder string) *Keeping {
	k := &Keeping{Settings: Default(), disk: disk, before: Default()}
	data, err := disk.Read()
	if errors.Is(err, fs.ErrNotExist) {
		k.SavedTo(lastFolder)
		return k
	}
	var refused []string
	if err == nil {
		k.Settings, refused, err = Decode(data)
	}
	switch {
	case err != nil:
		k.unread, k.found = err, wrong{kind: notRead, err: err}
	case len(refused) > 0:
		k.found = wrong{kind: notUsed, names: refused}
	}
	k.before, k.wrong = k.Clone(), k.found
	return k
}

// At is the file the settings are kept in.
func (k *Keeping) At() string { return k.disk.Path() }

// Unread says that the file held something this window did not use, so it
// started with a default where a person had chosen something else.
func (k *Keeping) Unread() bool { return k.wrong.kind == notRead || k.wrong.kind == notUsed }

// Chose says a person has just changed one of the settings, so from now on a
// file that could not be read is replaced. Until then it stays as it is: what
// is in it may be worth more to its owner than the size this window was closed
// at.
func (k *Keeping) Chose() { k.chose = true }

// Diagnosed remembers the address of a run that gave a report, on top of the
// list as the file has it now: another window may have added to it since, or
// been told to forget it.
func (k *Keeping) Diagnosed(typed string) bool {
	if data, err := k.disk.Read(); err == nil {
		if theirs, _, err := Decode(data); err == nil {
			k.Addresses, k.before.Addresses = theirs.Addresses, theirs.Clone().Addresses
		}
	}
	return k.Settings.Diagnosed(typed)
}

// Save writes what has changed since the settings were last read or written,
// and nothing when nothing has. It says whether the file now holds them.
func (k *Keeping) Save() bool {
	switch {
	case Same(k.Settings, k.before):
		// A change that could not be written and was then taken back leaves
		// nothing unsaved, and what was wrong before it.
		k.wrong = k.found
		return k.unread == nil
	case errors.Is(k.unread, ErrNewer), k.unread != nil && !k.chose:
		return false
	}
	if err := k.write(); err != nil {
		k.wrong = wrong{kind: notSaved, err: err}
		return false
	}
	k.before, k.found, k.wrong, k.unread = k.Clone(), wrong{}, wrong{}, nil
	return true
}

// write puts the settings in the file, over what another window changed in it
// since - and never over one a newer window has written there meanwhile.
func (k *Keeping) write() error {
	out := k.Settings
	if data, err := k.disk.Read(); err == nil {
		theirs, _, err := Decode(data)
		if errors.Is(err, ErrNewer) {
			return err
		}
		if err == nil {
			out = Merge(k.Settings, k.before, theirs)
		}
	}
	data, err := Encode(out)
	if err != nil {
		return err
	}
	return k.disk.Write(data)
}

// Wrong is what is wrong with the file, as a title and a sentence, and nothing
// when there is nothing to say.
func (k *Keeping) Wrong() (title, sentence string) {
	switch w := k.wrong; w.kind {
	case notRead:
		what := words.SettingsDamagedWhat
		if errors.Is(w.err, ErrNewer) {
			what = words.SettingsNewerWhat
		}
		return words.T(words.SettingsDamaged), fmt.Sprintf(words.T(what), reason(w.err))
	case notUsed:
		return words.T(words.SettingsPartly), fmt.Sprintf(words.T(words.SettingsPartlyWhat), strings.Join(w.names, ", "))
	case notSaved:
		return words.T(words.SettingsNotSaved), fmt.Sprintf(words.T(words.SettingsNotSavedWhat), reason(w.err))
	case nothingWrong:
		// nothing to say
	}
	return "", ""
}

// reason is an error as a sentence: in the window's own words where the error
// is this package's, and in the system's otherwise.
func reason(err error) string {
	switch {
	case errors.Is(err, ErrNewer):
		return words.T(words.SettingsNewer)
	case errors.Is(err, ErrNotSettings):
		return words.T(words.SettingsNotOurs)
	}
	return words.Sentence(err.Error())
}
