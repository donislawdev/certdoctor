package redact

import (
	"regexp"
	"strings"
)

// THE NAME OF AN ACCOUNT, WHERE A PATH CARRIES IT - ADR182, decided by the owner
// on 2026-12-22.
//
// A trust store under somebody's home is the ordinary case in L5, and its path
// is the evidence: masking the whole of it would remove the answer to "which
// file does this program read". So one segment goes, the one that names a
// person, and the rest of the path stays.
//
// ONLY INSIDE A PATH, NEVER THE BARE WORD. Accounts are called node, java and
// build, and a report about trust stores with every "node" replaced is no report.

// accountName is one path segment that can be an account's directory.
//
// WHAT IT MAY NOT HOLD IS WHAT A WINDOWS ACCOUNT NAME MAY NOT HOLD - " / \ [ ]
// : ; | = , + * ? < > - from Microsoft's documentation of the SAM-Account-Name
// attribute, read 2026-12-22. That keeps a match inside one path of a list
// separated by semicolons or colons, and it leaves out the brackets every
// pseudonym has, so text masked once is not masked again.
//
// A NAME MAY HOLD SPACES, AND ONLY A SEPARATOR AFTER IT PROVES WHERE IT ENDS.
// "C:\Users\bob bobby\ca.pem" is one name. "C:\Users\bob is not readable" is a
// name and a sentence, so without a separator the name stops at the first
// space, and before the punctuation that ends a sentence.
const (
	notInName   = `\\/"\[\]:;|=,+*?<>` + "`"
	accountName = `(?:([^` + notInName + `\s](?:[^` + notInName + `\r\n\t]*[^` + notInName + `\s])?)([\\/])` +
		`|([^` + notInName + `\s]*[^` + notInName + `\s.)'!]))`
	// atTheRoot stands before a path that starts at the root on Linux and macOS.
	// A closing bracket is refused beside the characters of a name: it ends a
	// host this package has already replaced, and the /home after that is a part
	// of a URL, before the replacement and after it.
	atTheRoot = `(?:^|[^A-Za-z0-9._\-\]])`
)

// homesOf are the places the systems this program ships for keep accounts in.
//
// WINDOWS, IN ANY CASE AND WITH EITHER SLASH: C:\Users, the same directory as
// Git Bash and WSL spell it (/c/Users, /mnt/c/Users), a share (\\server\Users,
// \\server\c$\Users), and the homes of a WSL distribution seen from Windows
// (\\wsl.localhost\Ubuntu\home).
//
// LINUX AND MACOS, ONLY AT THE ROOT: /home and /Users, with the prefixes that
// put the same directory elsewhere - /var/home on Fedora Silverblue, /usr/home,
// /export/home, and /System/Volumes/Data on macOS. A "home" further down a path
// is not one, and the store of every Java on macOS is under Contents/Home. A
// second slash before it is the root all the same, which is how a file:// URL
// spells it.
var homesOf = []struct {
	account *regexp.Regexp
	fold    bool
}{
	{regexp.MustCompile(`(?i)((?:\b[a-z][:$]|[\\/][a-z]|\\{2,}[^\\/\s]+)[\\/]+users[\\/]+` +
		`|[\\/]{2,}wsl(?:\$|\.localhost)[\\/]+[^\\/]+[\\/]+home[\\/]+)` + accountName), true},
	{regexp.MustCompile(`(` + atTheRoot + `(?:/var|/usr|/export|/System/Volumes/Data)?/(?:home|Users)/+)` + accountName), false},
}

// nobody are the directories beside the accounts that belong to none of them:
// the shared ones of Windows and macOS, the accounts of the systems themselves,
// and the one Homebrew installs into on Linux, which is where its certificates
// are.
var nobody = map[string]bool{
	".": true, "..": true,
	"public": true, "default": true, "default user": true, "all users": true, "shared": true,
	"linuxbrew": true, "root": true, "systemprofile": true, "localservice": true, "networkservice": true,
}

// Home names the home directory of the account this program runs as, for a home
// kept somewhere homesOf does not know: another drive, a profile share, /data.
//
// ITS LAST SEGMENT IS THE NAME, and only as part of this path - see above. A
// Windows path is matched in any case and with either slash. A directory with no
// name in it, the root of a disk or an account that is nobody's, gives an empty
// entry, which New drops.
func Home(dir string) Sensitive {
	segments := strings.FieldsFunc(dir, func(r rune) bool { return r == '/' || r == '\\' })
	last := len(segments) - 1
	if last < 1 || nobody[strings.ToLower(segments[last])] {
		return Sensitive{}
	}
	fold := true
	start, separator := `(?i)(\b`, `[\\/]+`
	switch {
	case strings.HasPrefix(dir, "/"):
		start, separator, fold = `(`+atTheRoot+`/+`, `/+`, false
	case strings.HasPrefix(dir, `\`):
		start = `(?i)([\\/]{2,}`
	}
	quoted := make([]string, 0, len(segments))
	for _, segment := range segments {
		quoted = append(quoted, regexp.QuoteMeta(segment))
	}
	// What follows the name is what cannot continue it, or the punctuation that
	// ends a sentence: another account, bob.corp beside bob, is not this one.
	return Sensitive{kind: kindAccount, text: segments[last], fold: fold, pattern: regexp.MustCompile(
		start + strings.Join(quoted[:last], separator) + separator + `)(` + quoted[last] + `)` +
			`([\\/\s"'` + "`" + `;,:)]|[.!?](?:\s|$)|$)`)}
}

// Accounts masks the names of accounts in the paths in s and nothing else,
// whatever the mode is. It is for a text that is no report: an error the server
// for AI assistants hands on while the person asks for masked names (ADR195), in
// which an example address has to stay an address.
func (r *Redaction) Accounts(s string) string { return r.maskAccounts(s) }

// maskAccounts replaces the name in every home a path goes through: this
// account's own, and any other a machine's configuration names, which is as
// personal.
//
// REPEATED UNTIL NOTHING CHANGES, because a match takes a character on either
// side of the name with it, and that character can belong to the next home in
// the text. One pass would leave that one to whoever masks the text again, and
// two copies of a report would disagree. Every pass that changes something puts
// a pseudonym where a name was, and no pattern here matches one, so it ends.
func (r *Redaction) maskAccounts(s string) string {
	for {
		masked := r.maskAccountsOnce(s)
		if masked == s {
			return s
		}
		s = masked
	}
}

func (r *Redaction) maskAccountsOnce(s string) string {
	for _, home := range r.sensitive {
		if home.kind == kindAccount && home.pattern.MatchString(s) {
			s = home.pattern.ReplaceAllString(s, "${1}"+r.accountPseudonym(home.text, home.fold)+"${3}")
		}
	}
	for _, homes := range homesOf {
		s = replaceMatches(homes.account, s, func(parts []string) string {
			name := parts[2] + parts[4]
			if nobody[strings.ToLower(name)] {
				return parts[0]
			}
			return parts[1] + r.accountPseudonym(name, homes.fold) + parts[3]
		})
	}
	return s
}

// replaceMatches rewrites every match from its groups.
//
// NOT ReplaceAllStringFunc WITH THE PATTERN ASKED AGAIN INSIDE IT: these
// patterns look at the character before the path, and a match cut out of its
// text has none, so the second look can read a different match than the first.
func replaceMatches(pattern *regexp.Regexp, s string, with func(parts []string) string) string {
	var out strings.Builder
	end := 0
	for _, at := range pattern.FindAllStringSubmatchIndex(s, -1) {
		parts := make([]string, len(at)/2)
		for i := range parts {
			if at[2*i] >= 0 {
				parts[i] = s[at[2*i]:at[2*i+1]]
			}
		}
		out.WriteString(s[end:at[0]])
		out.WriteString(with(parts))
		end = at[1]
	}
	out.WriteString(s[end:])
	return out.String()
}

// accountPseudonym is the pseudonym of one account, the same one however its
// path was spelled.
//
// KEYED WITH A SLASH IN FRONT, which no host has. A build machine and the
// account on it can both be called build, and [host-1] in the middle of a path
// would say that the directory belongs to a machine - the mix of two roles ADR32
// gave a resolver its own kind for.
func (r *Redaction) accountPseudonym(name string, fold bool) string {
	if fold {
		name = strings.ToLower(name)
	}
	return r.pseudonymFor(kindName, "/"+name)
}
