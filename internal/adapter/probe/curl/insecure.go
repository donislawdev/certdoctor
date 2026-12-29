package curl

import (
	"bytes"
	"io"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
)

// WHETHER curl'S CONFIGURATION FILE SWITCHES THE CERTIFICATE CHECK OFF - ADR169,
// a decision the owner delegated 2026-12-15. A file that does is the one case
// where the file says enough on its own: whatever else it names, a curl that
// accepts any certificate asks no store.
//
// ONLY A CERTAIN ANSWER COUNTS, because a warning about somebody's machine has
// to be true. curl reads the file line by line, and a line it cannot use ends
// the file there in curl 8 and is passed over in curl 7 - parseconfig and
// extract_param in src/tool_parsecfg.c and getparameter in src/tool_getparam.c
// of curl 8.24.0, read 2026-12-15 at
// https://github.com/curl/curl/tree/curl-8_24_0/src . A failing file never stops
// the run - operate in src/tool_operate.c ignores what parseconfig returns. So
// the check is off for certain when insecure stands before every line this
// program does not read and nothing after it turns the check back on, which
// both versions agree on. Lines it does not read are the options it has no
// table for, and it does not need one.
//
// THE LINES THAT DECIDE, as getparameter reads them: a name in long form,
// written alone or after "--", or the short form "-k", switches the check off,
// and "no-insecure" switches it back on - an exact, case-sensitive name with no
// value after it, since a value given to a switch is an error. "config" and
// "next" read another file or start another set of options, so a file holding
// either, or a cluster of short options with k, K or : in it, is not certain.
// curl 7 took a long name cut short when only one option began with it, so a
// name that begins one of these counts as one of them.

// configLimit is the most of a configuration file this program reads. curl
// reads lines of up to 10 MiB - MAX_CONFIG_LINE_LENGTH in src/tool_cfgable.h of
// curl 8.24.0 - so no line of a file this size is one curl gives up on.
const configLimit = 1 << 20

// readConfig reads at most one byte more than configLimit, so a file larger
// than that is known to be larger without being read whole.
func readConfig(source file.Source, path string) ([]byte, error) {
	reader, err := source(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	return io.ReadAll(io.LimitReader(reader, configLimit+1))
}

// lineKind is what one line of the file does to the certificate check.
type lineKind int

const (
	// lineSkip is a blank line or a comment, which curl passes over.
	lineSkip lineKind = iota
	// lineOther is a line this program does not read. curl may use it, or stop.
	lineOther
	// lineOn switches the check off - insecure.
	lineOn
	// lineOff switches it back on - no-insecure.
	lineOff
	// lineRisky reads another file, starts another set of options, or says
	// insecure in a way this program does not settle.
	lineRisky
)

// insecureLine says whether the file switches curl's certificate check off.
// certain is true when it does for certain, and line is the line that does it.
// Without certainty, line is the last line that says insecure in any form, or
// zero when none does.
func insecureLine(data []byte) (line int, certain bool) {
	if len(data) > configLimit || bytes.IndexByte(data, 0) >= 0 || bytes.IndexByte(data, 0x1a) >= 0 {
		// A NUL ends a line where curl's fgets ends it and Ctrl-Z ends a file
		// read as text on Windows, so the lines are not the ones split here.
		return mentionsInsecure(data), false
	}
	on, settled, mentioned := 0, true, 0
	for i, raw := range strings.Split(string(data), "\n") {
		kind, says := classify(raw)
		if says {
			mentioned = i + 1
		}
		switch kind {
		case lineSkip:
			// curl passes over a blank line and a comment, and so does this.
		case lineOn:
			if on == 0 {
				on = i + 1
			}
		case lineOff:
			on = 0
		case lineRisky:
			settled = false
		case lineOther:
			if on == 0 {
				settled = false
			}
		}
	}
	if settled && on > 0 {
		return on, true
	}
	return mentioned, false
}

// mentionsInsecure is the last line that says insecure at all, for a file whose
// lines this program does not split the way curl does.
func mentionsInsecure(data []byte) int {
	last := 0
	for i, raw := range strings.Split(string(data), "\n") {
		if _, says := classify(raw); says {
			last = i + 1
		}
	}
	return last
}

// configLine is one line of the file taken apart the way parseconfig does.
type configLine struct {
	// blank is an empty line or a comment.
	blank bool
	// token is the option as written, dashes and all, and rest what follows it
	// with the separators between the two passed over.
	token, rest string
}

func (l configLine) dashed() bool { return strings.HasPrefix(l.token, "-") }

// valued says the option was given a value.
func (l configLine) valued() bool { return strings.TrimFunc(l.rest, isSpace) != "" }

// lineOf takes one line apart.
func lineOf(raw string) configLine {
	text := strings.TrimLeft(raw, " \t")
	if text == "" || text[0] == '#' {
		return configLine{blank: true}
	}
	text = strings.TrimLeft(text, " \t\n\v\f\r")
	if text == "" {
		// A lone CR from a CRLF line ending is skipped as an empty line.
		return configLine{blank: true}
	}
	dashed := text[0] == '-'
	end := strings.IndexFunc(text, func(r rune) bool {
		return isSpace(r) || !dashed && (r == '=' || r == ':')
	})
	if end < 0 {
		return configLine{token: text}
	}
	// THE SEPARATORS ARE PASSED OVER ONLY AFTER A NAME WITHOUT A DASH - ISSEP.
	separators := " \t"
	if !dashed {
		separators = " \t=:"
	}
	return configLine{token: text[:end], rest: strings.TrimLeft(text[end+1:], separators)}
}

// classify says what one line does to the certificate check, and whether it is
// about insecure at all.
func classify(raw string) (lineKind, bool) {
	line := lineOf(raw)
	switch {
	case line.blank:
		return lineSkip, false
	case !line.dashed():
		return longName(line.token, line.valued())
	case strings.HasPrefix(line.token, "--"):
		name, _, hasValue := strings.Cut(line.token[2:], "=")
		return longName(name, line.valued() || hasValue)
	}
	return shortCluster(line.token[1:], line.valued())
}

// longName is what a long option name does. A value given to either switch is
// an error curl may stop on.
func longName(name string, valued bool) (lineKind, bool) {
	switch {
	case name == "insecure" && !valued:
		return lineOn, true
	case name == "no-insecure" && !valued:
		return lineOff, true
	case name == "":
		return lineOther, false
	}
	insecure := strings.HasPrefix("insecure", name) || strings.HasPrefix("no-insecure", name) ||
		strings.HasSuffix(name, "insecure") && strings.HasPrefix(name, "expand-")
	if insecure || strings.HasPrefix("config", name) || strings.HasPrefix("next", name) ||
		strings.HasPrefix(name, "expand-config") || strings.HasPrefix(name, "expand-next") {
		return lineRisky, insecure
	}
	return lineOther, false
}

// shortCluster is what a run of short options does. Only "-k" alone is
// settled: an option that takes a value takes the rest of the cluster, so a k
// further along may be a value and not the option.
func shortCluster(letters string, valued bool) (lineKind, bool) {
	switch {
	case letters == "k" && !valued:
		return lineOn, true
	case strings.ContainsAny(letters, "kK:"):
		return lineRisky, strings.Contains(letters, "k")
	}
	return lineOther, false
}

// isSpace is ISSPACE in curl: the six white space characters of the C locale.
func isSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
}
