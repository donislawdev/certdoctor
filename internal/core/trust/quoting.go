package trust

import "strings"

// unwritablePath is the sentence a row carries when a command exists in
// principle and this program will not write it - ADR59. It is not the ordinary
// nil answer, which needs no explanation, so it says which of the two happened.
const unwritablePath = "no command is offered for it: the path holds a character that a shell would read as an " +
	"instruction rather than as part of a name, and a line this program cannot write safely is not written at all"

// windowsMetacharacters are the characters that quoting on Windows does NOT
// make literal, so a path carrying one gets no command at all - ADR59.
//
// EACH ONE IS MEASURED ON THIS MACHINE AND HAS AN OFFICIAL SOURCE, because the
// whole point of this list is that it is a claim about somebody else's shell -
// inviolable rule 18. Measured 2026-08-26:
//
//   - "%": cmd /c echo "a%USERNAME%b" printed "aTestttb". Documented at
//     https://learn.microsoft.com/windows-server/administration/windows-commands/cmd
//     (read 2026-08-26): "To substitute variable values in the command line or
//     scripts, enclose the variable name in percent signs".
//   - "$" and the backquote: this command begins with "cmd /c" and is pasted
//     into whatever shell the person is using, which on Windows is as likely to
//     be PowerShell. Measured: "z$(1+1)z" printed z2z. Documented at
//     https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_quoting_rules
//     (read 2026-08-26): a double-quoted string is an expandable string and the
//     backquote is the escape character.
//   - the double quote itself ends the quoting and cannot be escaped in a way
//     both shells agree on.
//
// WHAT IS DELIBERATELY NOT HERE, AND IT IS A DECISION RATHER THAN AN OVERSIGHT.
// "&", "|", "<", ">" and "^" ARE made literal by the quotes - measured, cmd /c
// echo "a&b|c^d<e>f" printed the lot unchanged - so refusing them would take the
// command away from paths that are perfectly ordinary. "!" is expanded only when
// delayed expansion has been turned on, which the same Microsoft page says is
// off by default, so it stays out too and stands named in ADR59 as the residual.
const windowsMetacharacters = "%\"$`"

// quoteFor writes one path so that a shell reads it as a single literal word,
// and answers false when this program cannot write it safely at all.
//
// THIS IS THE ONLY LINE THIS PROGRAM HANDS A PERSON TO RUN, and the path in it
// comes from somebody else's configuration - http.sslCAInfo out of a gitconfig,
// CURL_CA_BUNDLE out of the environment. The double quotes that used to stand
// here stop a space from becoming two arguments and stop nothing else: a POSIX
// shell still expands $(...) inside them.
//
// THE POSIX FORM IS THE APOSTROPHE, and the escape looks strange because the
// standard leaves no other way. IEEE Std 1003.1-2024, Shell Command Language
// section 2.2.2 (read 2026-08-26,
// https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html):
// "Enclosing characters in single-quotes shall preserve the literal value of
// each character within the single-quotes. A single-quote cannot occur within
// single-quotes." So an apostrophe is written by leaving the quoting, escaping
// one apostrophe, and going back in. Measured in WSL the same day, from a file
// rather than a one-liner: single quotes left $(...) and ${...} untouched.
//
// A CONTROL CHARACTER IS REFUSED ON BOTH PLATFORMS, and the reason is the report
// rather than the shell: a newline inside apostrophes is legal and would turn one
// printed line into two, which is a command nobody can paste.
func quoteFor(platform, s string) (string, bool) {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	if platform == "windows" {
		if strings.ContainsAny(s, windowsMetacharacters) {
			return "", false
		}
		return `"` + s + `"`, true
	}
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`, true
}

// absoluteOn reports whether a path names one file wherever it is used from:
// a drive and a separator, or a UNC name, on Windows, and a leading slash
// elsewhere.
func absoluteOn(platform, path string) bool {
	if platform == "windows" {
		drive := len(path) >= 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/')
		return drive || strings.HasPrefix(path, `\\`)
	}
	return strings.HasPrefix(path, "/")
}
