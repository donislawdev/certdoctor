package settings

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/core/switches"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// maxLine is the longest text kept, in bytes: past any path or address a
// person types, and a bound that leaves the whole file under MaxFile.
const maxLine = 2048

// Refusal is why a thing typed is not kept.
type Refusal int

const (
	// Kept is no refusal.
	Kept Refusal = iota
	// TooLong is past maxLine, or not text a file can hold.
	TooLong
	// NotSeconds is a limit the command line would not take.
	NotSeconds
	// NotAddress is an address that does not read as one.
	NotAddress
	// MayHoldPassword is an address with a user name in it, or with something
	// that may be one.
	MayHoldPassword
	// NotWhole is a folder that is not a whole path.
	NotWhole
)

// Sentence is what the window says under the field, and nothing for a value
// that is kept.
func (r Refusal) Sentence() string {
	switch r {
	case TooLong:
		return words.T(words.SettingsTooLong)
	case NotSeconds:
		return fmt.Sprintf(words.T(words.SettingsSeconds), switches.MaxBudgetSeconds)
	case NotAddress:
		return words.T(words.SettingsNotAddress)
	case MayHoldPassword:
		return words.T(words.SettingsPassword)
	case NotWhole:
		return words.T(words.SaveNotWhole)
	case Kept:
		// nothing to say
	}
	return ""
}

// judge says whether value may be kept as the default of an option. Empty is
// no default, and always may be.
func judge(o request.Option, value string) Refusal {
	switch {
	case value == "":
		return Kept
	case !holds(value):
		return TooLong
	case o.Control() == request.Seconds:
		if !switches.IsBudget(value) {
			return NotSeconds
		}
	case strings.Contains(value, "@"):
		// Anywhere in it, and not only where a user name stands in an address
		// that is written right: a password with a slash in it moves the @
		// past where a reader of addresses looks for one.
		return MayHoldPassword
	default:
		// "user:secret" reads as an address too, of a scheme called user: that
		// is a password being typed without http:// before it, one letter from
		// the @ that would give it away.
		if u, err := url.Parse(value); err != nil || u.Opaque != "" {
			return NotAddress
		}
	}
	return Kept
}

// judgeFolder says whether a folder may be kept: none, or a whole path.
func judgeFolder(folder string) Refusal {
	switch {
	case folder == "":
		return Kept
	case !holds(folder):
		return TooLong
	case !filepath.IsAbs(folder):
		return NotWhole
	}
	return Kept
}

// holds says whether a text can be written to the file and read back as it
// is: not too long, and of characters a person can type.
func holds(text string) bool {
	return len(text) <= maxLine && utf8.ValidString(text) && !strings.ContainsFunc(text, unicode.IsControl)
}

// origin is the scheme, host and port of an address typed, in small letters,
// and nothing for an address that is not one of a web server or that this
// cannot take apart safely.
func origin(typed string) string {
	u, err := url.Parse(strings.TrimSpace(typed))
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	// An @ left once the user name is taken off is one the reader did not take
	// for the end of a password, so what it took for the host may be a part of
	// one. A percent sign in a host is the zone of an address on one network
	// card of this machine, which reads back as something else.
	u.User = nil
	if strings.Contains(u.String(), "@") || strings.Contains(u.Host, "%") {
		return ""
	}
	address := u.Scheme + "://" + strings.ToLower(u.Host)
	if !holds(address) {
		return ""
	}
	return address
}
