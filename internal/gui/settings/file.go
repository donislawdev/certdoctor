package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// The file is one JSON object, a name for each setting and "version". It is
// read one setting at a time, so a value somebody changed by hand to one the
// window does not take costs that setting and none of the others.

const (
	// File is the name of the file, in the folder the toolkit gives the window.
	File = "settings.json"
	// MaxFile is the most of it that is read. What the window writes stays far
	// below: ten addresses and a few lines, each under maxLine.
	MaxFile = 64 << 10
	// version is the shape written. A file of a later one was written by a
	// later window, and is not guessed at.
	version = 1
)

// Why a file cannot be read as settings at all.
var (
	// ErrNotSettings is a file that is something else, or damaged.
	ErrNotSettings = errors.New("not settings this window can read")
	// ErrNewer is a file a later window wrote.
	ErrNewer = errors.New("settings of a later version")
)

// field is one setting in the file.
type field struct {
	name string
	get  func(Settings) any
	// set takes the value the file has, and says whether it is one the window
	// takes.
	set func(*Settings, json.RawMessage) bool
}

// kept is a field at a place in Settings, of the values fine lets through.
func kept[T any](name string, at func(*Settings) *T, fine func(T) bool) field {
	return field{
		name: name,
		get:  func(s Settings) any { return *at(&s) },
		set: func(s *Settings, raw json.RawMessage) bool {
			v, ok := read(raw, fine)
			if ok {
				*at(s) = v
			}
			return ok
		},
	}
}

// read is the value raw holds, when it is of the right kind and fine. A null
// is of no kind: the language's own reader would take it for an empty one.
func read[T any](raw json.RawMessage, fine func(T) bool) (T, bool) {
	var v, none T
	if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &v) != nil || !fine(v) {
		return none, false
	}
	return v, true
}

// either is the rule of a setting that is on or off.
func either(bool) bool { return true }

// fields is every setting in the file, in the order the window names them in.
var fields = slices.Concat(
	[]field{
		kept("language", func(s *Settings) *words.Language { return &s.Language },
			func(l words.Language) bool { return l == "" || l.Name() != "" }),
		kept("text_percent", func(s *Settings) *int { return &s.Text },
			func(percent int) bool { return slices.Contains(TextSizes, percent) }),
		kept("keep_window_size", func(s *Settings) *bool { return &s.KeepSize }, either),
		kept("window_size", func(s *Settings) *Size { return &s.Size },
			func(z Size) bool { return z == Size{} || z.fits() }),
	},
	starts(),
	[]field{
		kept("report_folder", func(s *Settings) *string { return &s.Folder }, isFolder),
		kept("last_folder", func(s *Settings) *string { return &s.LastFolder }, isFolder),
		kept("keep_addresses", func(s *Settings) *bool { return &s.KeepAddresses }, either),
		addresses(),
	},
)

func isFolder(folder string) bool { return judgeFolder(folder) == Kept }

// addresses is the list of them, written as an empty list when there are none.
func addresses() field {
	f := kept("addresses", func(s *Settings) *[]string { return &s.Addresses }, areOrigins)
	f.get = func(s Settings) any { return append([]string{}, s.Addresses...) }
	return f
}

// areOrigins says whether a list is one the window could have written: no
// longer than it keeps, and nothing in it but schemes, hosts and ports.
func areOrigins(list []string) bool {
	return len(list) <= MaxAddresses &&
		!slices.ContainsFunc(list, func(a string) bool { return a == "" || origin(a) != a })
}

// starts is a field for the default of every option the window offers, so an
// option added to the form is kept with nothing written here.
func starts() []field {
	all := make([]field, len(request.Offered))
	for i, o := range request.Offered {
		if o.Control() == request.Tick {
			all[i] = ticks(o)
		} else {
			all[i] = types(o)
		}
	}
	return all
}

// startName is the name of an option's default in the file.
func startName(o request.Option) string { return "start_with." + o.Switch }

func ticks(o request.Option) field {
	return field{
		name: startName(o),
		get:  func(s Settings) any { return s.Ticked[o.Switch] },
		set: func(s *Settings, raw json.RawMessage) bool {
			on, ok := read(raw, either)
			if ok {
				s.Tick(o, on)
			}
			return ok
		},
	}
}

func types(o request.Option) field {
	return field{
		name: startName(o),
		get:  func(s Settings) any { return s.Typed[o.Switch] },
		set: func(s *Settings, raw json.RawMessage) bool {
			value, ok := read(raw, func(v string) bool { return judge(o, v) == Kept })
			if ok {
				s.Type(o, value)
			}
			return ok
		},
	}
}

// Encode is the file s is written as.
func Encode(s Settings) ([]byte, error) {
	file := map[string]any{"version": version}
	for _, f := range fields {
		file[f.name] = f.get(s)
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	// An address keeps its & as a person reads it: this is no web page.
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	err := e.Encode(file)
	return out.Bytes(), err
}

// byteOrderMark begins a file some editors save, and is no part of JSON.
var byteOrderMark = []byte{0xef, 0xbb, 0xbf}

// Decode reads a file: the settings it holds, with the default wherever it
// holds none, and the names of those it holds a value for that the window does
// not take. A name the window does not know is passed over.
func Decode(data []byte) (Settings, []string, error) {
	s := Default()
	if len(data) > MaxFile {
		return s, nil, ErrNotSettings
	}
	var file map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimPrefix(data, byteOrderMark), &file) != nil {
		return s, nil, ErrNotSettings
	}
	wrote, ok := read(file["version"], func(v int) bool { return v >= version })
	switch {
	case !ok:
		return s, nil, ErrNotSettings
	case wrote > version:
		return s, nil, ErrNewer
	}
	var refused []string
	for _, f := range fields {
		if raw, there := file[f.name]; there && !f.set(&s, raw) {
			refused = append(refused, f.name)
		}
	}
	s.settle()
	return s, refused, nil
}

// settle erases what is not kept any more: a file changed by hand, or by two
// windows, can hold a list with the keeping of it turned off.
func (s *Settings) settle() {
	s.KeepsAddresses(s.KeepAddresses)
	s.KeepsSize(s.KeepSize)
}

// Merge is what to write over a file that holds theirs: mine, with every
// setting unchanged since before - what this window last read or wrote - as
// the file has it. Two windows open at once then each keep what was changed in
// them, rather than the one closed last putting everything back.
func Merge(mine, before, theirs Settings) Settings {
	merged := mine.Clone()
	for _, f := range fields {
		if bytes.Equal(f.written(mine), f.written(before)) {
			f.set(&merged, f.written(theirs))
		}
	}
	merged.settle()
	return merged
}

// Same says whether two windows' settings would be written the same.
func Same(a, b Settings) bool {
	return !slices.ContainsFunc(fields, func(f field) bool { return !bytes.Equal(f.written(a), f.written(b)) })
}

// written is the setting as the file has it. Every setting is text, a number,
// yes or no, or a list of text, so there is none the encoder refuses.
func (f field) written(s Settings) json.RawMessage {
	raw, _ := json.Marshal(f.get(s))
	return raw
}
