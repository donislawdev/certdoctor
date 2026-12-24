package report

import (
	"fmt"
	// strings is here to ask whether a placeholder a fix declares can actually be
	// FOUND in the command it belongs to - a list of things to replace that names
	// something not present is a list nobody can act on.
	"strings"
)

// SetForAccount and SetForShell open the two commands that set a variable: setx
// keeps it for the account, export for one shell. The trust matrix and the rows
// about proxies both write them, and the window knows such a command by these
// openings and says when it cannot see what one did, so it holds copies of the
// two (internal/guard/window_test.go).
const (
	SetForAccount = "setx "
	SetForShell   = "export "
)

// Fix is a command this program produces and a PERSON RUNS.
//
// IT IS THE ONLY THING HERE THAT LEAVES THE REPORT AND ACTS. Everything else
// this program emits is a description that is wrong at worst; a command is wrong
// AND executed. That difference is why the fields below are shaped to make the
// uncomfortable half impossible to omit: what has to be filled in by hand, and
// what rights it needs, are fields rather than sentences somebody might trim.
type Fix struct {
	// Command is the literal command line, carrying REAL paths from this machine
	// - docs/20 rule 6. A template with a specimen path in it is worth nothing,
	// because the whole value of the last column is that it names the file that
	// is actually there.
	Command string
	// Placeholders names every part of Command the person must replace, spelled
	// exactly as it appears there. It is NEVER nil, and an empty slice says the
	// command is ready to paste.
	//
	// IT IS A FIELD RATHER THAN PROSE because a consumer must be able to tell a
	// ready command from a draft without reading English. At least one entry is
	// normal: the certificate to import is not on the wire - a middlebox root
	// never is - and this program writes it out only with --save-ca, and only
	// when a store on this machine already trusts it (ADR166).
	Placeholders []string
	// RequiresElevation says the command needs administrator or root rights, and
	// Elevation says why in one sentence. docs/20 rule 5 wants that said BEFORE
	// the command is run, because finding out from a permission error is finding
	// out too late. Elevation is set exactly when RequiresElevation is true.
	RequiresElevation bool
	Elevation         string
	// Caveat is a limit worth knowing that does not stop the command working,
	// and is empty when there is none. It is where docs/08 section 4 lands: an
	// option that behaves differently in somebody's arrangement has to say so.
	Caveat string
	// AliasFrom is the saved authority a keytool command names in the keystore -
	// ADR166 - and nil on every other command.
	//
	// IT IS FOR THE MASKING AND NOT PART OF THE JSON, as FileEnd is not. The
	// name in the command spells the authority's common name in lower case and
	// without its dots, so a host --redact hides elsewhere would come through in
	// it unless the masking can build the name again from a masked common name.
	AliasFrom *Anchor
}

func (f *Fix) breach() string {
	switch {
	case f.Command == "":
		return "carries a remediation with no command in it"
	case f.Placeholders == nil:
		return "carries a remediation with no placeholder list, and an empty one is the answer for a command that is ready to paste"
	case f.RequiresElevation && f.Elevation == "":
		return "says its remediation needs elevated rights and does not say why"
	case !f.RequiresElevation && f.Elevation != "":
		return "says its remediation needs no elevated rights and explains why it does"
	}
	for _, placeholder := range f.Placeholders {
		if placeholder == "" {
			return "names an empty placeholder, which no reader could find in the command"
		}
		if !strings.Contains(f.Command, placeholder) {
			return fmt.Sprintf("names the placeholder %q, which does not appear in the command it belongs to", placeholder)
		}
	}
	return ""
}

// Anchor is a certificate a trust store on this machine already accepts as the
// end of a path - ADR166.
//
// ONLY A CERTIFICATE THIS MACHINE ALREADY TRUSTS, NEVER ONE OFF THE WIRE - the
// owner's decision. A root the server sent, written out and named in a ready
// command, would leave a person one paste away from trusting whatever authority
// the network chose to present, which is what an attacker needs. A copy of what
// a store here already accepts only carries trust the machine gives across to a
// store that lacks it.
type Anchor struct {
	// DER is the certificate as the store holds it.
	DER []byte
	// CommonName is the common name of its subject, and empty when it has none.
	CommonName string
	// FingerprintSHA256 is SHA-256 over DER in lower-case hex, spelled as
	// every other fingerprint in this report.
	FingerprintSHA256 string
	// SelfSigned says the certificate issued itself. Only such a certificate
	// ends a chain for every runtime here: node takes no other as an anchor,
	// measured with probe S27 (ADR111 part 3).
	SelfSigned bool
}

// Complete says the anchor carries what a command needs from it: the bytes to
// write and a whole fingerprint to name it by.
func (a Anchor) Complete() bool {
	if len(a.DER) == 0 || len(a.FingerprintSHA256) != 64 {
		return false
	}
	for _, r := range a.FingerprintSHA256 {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// TrustedAnchor is the anchor of a store that, all said, trusts the presented
// chain, and nil for every other row - see Anchor on TrustStore.
func (t TrustStore) TrustedAnchor() *Anchor {
	if t.TrustsPresentedChain == nil || !*t.TrustsPresentedChain || t.NotAssessed != "" || t.Anchor == nil {
		return nil
	}
	return t.Anchor
}
