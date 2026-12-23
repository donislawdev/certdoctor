// Package settings is what the window keeps between one start and the next:
// what a person chose on the Settings screen, and the few things the window
// remembers for them. It holds the rules - what may be kept, how much of it,
// what is erased together - and nothing of the toolkit, the disk or the time,
// so every one of them is checked without a window (GUI rule 15).
//
// These are the window's own. The command line reads none of them: a run
// started in a terminal means the same on every machine, whatever was chosen
// in a window there (D32).
package settings

import (
	"maps"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

const (
	// MaxAddresses is how many addresses the window suggests at most.
	MaxAddresses = 10
	// maxSide is the longest side of a window kept, in the toolkit's units:
	// past any screen, and a bound on what a file can ask the window for.
	maxSide = 20000
)

// TextSizes are the sizes of text offered, in percent of the usual one. Whole
// tens, because the toolkit rounds its scale to tenths (fyne v2.8.5,
// internal/driver/glfw/scale.go, calculateScale): 115 would be drawn as 120 on
// a screen at 100 percent.
var TextSizes = []int{usualText, 110, 120, 130, 150}

// usualText is the size of text a window starts with.
const usualText = 100

// Size is the window's size in the toolkit's units, and nothing for one not
// kept.
type Size struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Settings is everything the window keeps.
type Settings struct {
	// Language is the language chosen, empty for the system's.
	Language words.Language
	// Text is the size of the text, one of TextSizes.
	Text int
	// KeepSize says the window opens at the size it was closed at, which is
	// Size.
	KeepSize bool
	Size     Size
	// Typed and Ticked are what the options of a new diagnosis start with, by
	// switch, as a request holds them. An option left alone is not in them.
	Typed  map[string]string
	Ticked map[string]bool
	// Folder is the folder chosen for reports, empty for the one a file was
	// last saved to, which is LastFolder.
	Folder, LastFolder string
	// KeepAddresses says the addresses diagnosed are kept, in Addresses, the
	// newest first.
	KeepAddresses bool
	Addresses     []string
}

// Default is what a window starts with when nothing is kept: the system's
// language, the usual size, the command line's own defaults - and no address
// kept until a person asks for that.
func Default() Settings {
	return Settings{Text: usualText, KeepSize: true, Typed: map[string]string{}, Ticked: map[string]bool{}}
}

// Clone is a copy that shares nothing with s.
func (s Settings) Clone() Settings {
	s.Typed, s.Ticked, s.Addresses = maps.Clone(s.Typed), maps.Clone(s.Ticked), slices.Clone(s.Addresses)
	return s
}

// Speaks is the language to speak on a system set to locale: the one chosen,
// or the system's.
func (s Settings) Speaks(locale string) words.Language {
	if s.Language != "" {
		return s.Language
	}
	return words.ForSystem(locale)
}

// Start is the request the form of a new diagnosis starts with: the options
// kept, and no address.
func (s Settings) Start() request.Request {
	return request.Request{Typed: maps.Clone(s.Typed), Ticked: maps.Clone(s.Ticked)}
}

// SaveFolder is the folder a file is offered to be saved in: the one chosen,
// or the one last saved to - or nothing the first time.
func (s Settings) SaveFolder() string {
	if s.Folder != "" {
		return s.Folder
	}
	return s.LastFolder
}

// Type keeps what was typed as the default of an option, or says why it
// cannot be kept. What is refused leaves the option with no default rather
// than with the one before it, so nothing of a password typed letter by letter
// stays behind.
func (s *Settings) Type(o request.Option, typed string) Refusal {
	value := strings.TrimSpace(typed)
	refused := judge(o, value)
	if refused != Kept || value == "" {
		delete(s.Typed, o.Switch)
		return refused
	}
	s.Typed[o.Switch] = value
	return Kept
}

// Tick keeps whether an option starts ticked.
func (s *Settings) Tick(o request.Option, on bool) {
	if !on {
		delete(s.Ticked, o.Switch)
		return
	}
	s.Ticked[o.Switch] = true
}

// SaveTo keeps the folder typed for reports, or says why it cannot be kept.
// What is refused leaves no folder chosen.
func (s *Settings) SaveTo(typed string) Refusal {
	folder := strings.TrimSpace(typed)
	refused := judgeFolder(folder)
	if refused != Kept {
		folder = ""
	}
	s.Folder = folder
	return refused
}

// SavedTo remembers the folder a file was just saved to. One that cannot be
// kept is forgotten: the next file is then offered where the first was.
func (s *Settings) SavedTo(folder string) {
	if judgeFolder(folder) != Kept {
		folder = ""
	}
	s.LastFolder = folder
}

// KeepsSize turns keeping the window's size on or off, and off erases it.
func (s *Settings) KeepsSize(on bool) {
	s.KeepSize = on
	if !on {
		s.Size = Size{}
	}
}

// Closed remembers the size the window was closed at, when that is kept.
func (s *Settings) Closed(at Size) {
	if s.KeepSize && at.fits() {
		s.Size = at
	}
}

// fits says whether a size is one a window can have.
func (z Size) fits() bool {
	return z.Width > 0 && z.Height > 0 && z.Width <= maxSide && z.Height <= maxSide
}

// KeepsAddresses turns keeping the addresses diagnosed on or off, and off
// erases them.
func (s *Settings) KeepsAddresses(on bool) {
	s.KeepAddresses = on
	if !on {
		s.Addresses = nil
	}
}

// Diagnosed remembers the address of a run that gave a report, when addresses
// are kept: its scheme, host and port, at the top of the list and nowhere else
// in it. It says whether the list changed. An address this cannot take apart
// is not kept.
func (s *Settings) Diagnosed(typed string) bool {
	address := origin(typed)
	if !s.KeepAddresses || address == "" || len(s.Addresses) > 0 && s.Addresses[0] == address {
		return false
	}
	others := slices.DeleteFunc(slices.Clone(s.Addresses), func(kept string) bool { return kept == address })
	s.Addresses = append([]string{address}, others...)
	s.Addresses = s.Addresses[:min(len(s.Addresses), MaxAddresses)]
	return true
}

// Remembers says whether there is anything for Forget to erase.
func (s Settings) Remembers() bool {
	return len(s.Addresses) > 0 || s.LastFolder != "" || s.Size != Size{}
}

// Forget erases what the window remembered on its own - the addresses, the
// last folder and the size - and nothing a person chose.
func (s *Settings) Forget() { s.Addresses, s.LastFolder, s.Size = nil, "", Size{} }
