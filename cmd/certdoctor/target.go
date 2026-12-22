package main

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/dnsmsg"
	"github.com/donislawdev/certdoctor/internal/core/idna"
)

// targetReduction records what the report shows as the target and whether
// anything was taken out of it.
type targetReduction struct {
	target string
	// removed says something was dropped, so the report can say so rather than
	// present a shortened URL as if it were the whole one.
	removed bool
}

// readTarget validates the URL, masks it, and hands back the redaction the whole
// run will use.
//
// THE TARGET IS MASKED BY POSITION, NOT BY NAME, and it is the only thing in
// this program that is. Everything else arrives from the machine, where a value
// that looks ordinary usually is. This one is typed by a person under time
// pressure and can be a secret in three places at once: user info, a token in
// the query, a session identifier in the path. There is no name to ask about, so
// the rule is positional - user info replaced, every query VALUE replaced with
// its name kept, the whole path reduced to one marker, the fragment dropped
// without one because it never reaches a server.
//
// It used to be reduced to its origin instead, with the report saying so, for
// the length of time between the entry point existing and the masking function
// being wired to it. That is over: the origin was strictly narrower than this,
// so the change can only show more.
//
// The redaction is built here because this is where the mode is known, and it is
// ONE instance for the whole report - a pseudonym has to mean the same machine
// wherever it appears.
//
// The scheme is required rather than guessed. Guessing would have to cope with
// "localhost:8080", which the URL parser reads as the scheme "localhost" and
// the opaque part "8080", and a tool that quietly diagnoses a different address
// than the one asked about is worse than one that asks for a clearer question.
// It returns TWO urls: the one the run uses and the one the report shows. They
// are the same object for every ASCII name, which is every name this program
// could diagnose before 2026-08-26.
func readTarget(o *options) (wire *url.URL, typed *url.URL, f *fault) {
	raw := o.target
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, nil, usageFault(
			"%q is not a URL certdoctor can read: %v. Give one like https://example.com", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		// The input and the suggestion are quoted rather than pasted in. Both
		// contain what the user typed, and %s reproduced that byte for byte
		// onto a terminal: a bidirectional override or a zero width character
		// in a URL from a ticket came straight back out, unescaped, into
		// somebody's console and their log. The parser refuses ASCII control
		// characters, which is why this looked safe - it does not refuse the
		// ones above them. The scheme alone goes in bare: the parser lets
		// nothing into it but ASCII letters, digits, plus, minus and dot.
		if parsed.Scheme != "" && !readAsHostAndPort(raw) {
			return nil, nil, usageFault(
				"%q uses the %s scheme, and certdoctor diagnoses only http:// and https:// addresses. Give one like https://example.com",
				raw, parsed.Scheme)
		}
		return nil, nil, usageFault(
			"%q has no http:// or https:// scheme. Without one a host name cannot be told from a port number, so write it out, for example %q",
			raw, withScheme(raw))
	}
	if parsed.Host == "" {
		return nil, nil, usageFault("%q names no host. Give one like https://example.com", raw)
	}

	// A HOST THAT IS ONLY A PORT IS REFUSED HERE FOR THE SAME REASON THE PORT
	// RANGE IS - ADR60, and the check above is not the same check. url.URL.Host
	// carries the port, so "https://:8080" has a Host of ":8080", which is not
	// empty, and a Hostname of "" which is. Measured on this binary: the empty
	// name travelled into L1, every row it built carried no name at all, the
	// finding contract refused them - correctly - and the layer was thrown away
	// whole as "the layer broke its own contract". That sentence says THIS
	// PROGRAM is defective about something a person mistyped. The same happens
	// for "https://user@:80" and "http://:".
	if parsed.Hostname() == "" {
		return nil, nil, usageFault(
			"%q has a port but no host name. Give one like https://example.com:8080", raw)
	}

	// A PORT OUTSIDE 1-65535 IS REFUSED HERE, WHERE IT IS STILL A TYPING MISTAKE.
	//
	// url.Parse accepts any run of digits after the colon, so ":99999" arrived
	// intact and was carried all the way into a finding - where the report
	// contract refuses it, correctly, as a port that is not a port. Measured on
	// this binary: L3 was thrown away whole and reported as "the layer broke its
	// own contract", which says THIS PROGRAM is defective about an input a person
	// mistyped, and L4 then said the name had resolved to no address about a name
	// that had resolved to four.
	//
	// The upper bound is not ours to choose: a TCP port is sixteen bits, and zero
	// is reserved rather than dialable.
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return nil, nil, usageFault(
				"%q asks for port %s, and a port is a number from 1 to 65535", raw, port)
		}
	}

	// The host is lower cased and nothing else is. Names in DNS are case
	// insensitive, so EXAMPLE.COM and example.com are one machine - and left
	// alone they became two: two different targets in two reports of the same
	// run, a difference --compare would report where nothing had changed, and
	// two different pseudonyms under --redact for one host. A path and a query
	// are case sensitive and are left exactly as they were.
	//
	// It is done HERE rather than inside the masking rule, so that the rule for
	// the target stays the rule the owner approved and nothing else.
	parsed.Host = strings.ToLower(parsed.Host)

	// TWO SPELLINGS FROM HERE ON, AND WHICH ONE A CALLER GETS IS DECIDED BY THE
	// ORDER THEY COME BACK IN. The first is what every query, connection and SNI
	// extension uses; the second is what the person typed and what the report
	// shows. Everything downstream takes the first, so a call site added later
	// gets the wire spelling without having to know this paragraph exists - and
	// the two that need the typed one ask for it by name.
	//
	// It is the shape ADR34 already uses for a resolver address, for the same
	// reason: one machine, two ways of writing it, and a guard comparing strings
	// in between.
	// Assigned rather than declared: wire is one of the named results, and err
	// came back from url.Parse at the top.
	wire, err = wireForm(parsed)
	if err != nil {
		return nil, nil, usageFault("%q cannot be asked about: %v", raw, err)
	}

	// A NAME THAT CANNOT GO ON THE WIRE IS REFUSED HERE, WHERE IT IS STILL A
	// TYPING MISTAKE - ADR60 again, and the rule is BORROWED rather than
	// written: dnsmsg owns it, this asks. A copy here would be one rule in two
	// places, which is the shape OBS50 has taken four times in this tree.
	//
	// It is asked about the WIRE spelling, because that is the string the
	// resolving layer is handed and the one dnsmsg will encode - an IDN whose
	// A-label runs over a length limit has to be caught by the same question.
	//
	// Measured on this binary: "https://a..b", "https://." and a name with a
	// 70-byte label all produced L1 FAIL and exit 4 - a verdict about somebody's
	// DNS for a name no resolver could have been asked about - and every row
	// said this machine's own resolver "gave no answer ... a reply arrived and
	// could not be read", about a query that never left and a reply that never
	// came. That is inviolable rule 18 broken against our own run, and it names
	// an innocent third party while doing it.
	if err := dnsmsg.EncodableName(wire.Hostname()); err != nil {
		return nil, nil, usageFault("%q cannot be asked about: %v", raw, err)
	}
	return wire, parsed, nil
}

// readAsHostAndPort says the URL parser took a host and its port for a
// scheme: "localhost:8080" parses as the scheme "localhost" followed by "8080",
// and "example.com:443" as the scheme "example.com". What follows the colon of
// a scheme is never a digit - "//" and an address, or a part of its own such
// as mailto's - so a digit, or nothing at all, means the person typed a host
// and left the scheme out. The first colon is the one the parser split at,
// because a scheme cannot contain one.
func readAsHostAndPort(raw string) bool {
	_, after, _ := strings.Cut(raw, ":")
	return after == "" || (after[0] >= '0' && after[0] <= '9')
}

// withScheme is the suggestion for an input that has no scheme: what the
// person typed with https:// in front, less any slashes it started with, so
// "//example.com" and "/example.com" are not answered with three or four. A
// suggestion is only ever an address this program diagnoses - one that would
// still name no host, such as the one for "/", gives way to the example every
// other refusal here uses.
func withScheme(raw string) string {
	suggestion := "https://" + strings.TrimLeft(raw, "/")
	if u, err := url.Parse(suggestion); err != nil || u.Hostname() == "" {
		return "https://example.com"
	}
	return suggestion
}

// wireForm is the target with its host in the spelling that goes on the wire.
//
// AN ASCII NAME COMES BACK AS THE SAME URL, and that is what keeps this change
// off the path every name this program has ever diagnosed. Only a host carrying
// a code point above 0x7F is converted at all.
func wireForm(typed *url.URL) (*url.URL, error) {
	host := typed.Hostname()
	ascii, err := idna.ToASCII(host)
	if err != nil {
		return nil, err
	}
	wire := *typed
	if ascii == host {
		return &wire, nil
	}
	// THE PORT IS REJOINED BY HAND RATHER THAN WITH net.JoinHostPort, and the
	// reason is that the brackets that function adds are for a host containing a
	// colon. An A-label cannot: it is the ACE prefix followed by letters, digits
	// and hyphens. Doing it here also keeps package net out of this file, which
	// is the one place the dial allowlist is not the thing stopping it.
	wire.Host = ascii
	if port := typed.Port(); port != "" {
		wire.Host = ascii + ":" + port
	}
	return &wire, nil
}

// plaintext says the target does not use TLS - ADR100, which closed OBS149.
//
// THE ONE PLACE THIS RULE LIVES. L4 and L5 are both handed its answer and
// neither reads the scheme itself, because a second copy of "http means no TLS"
// is the shape OBS50 measured disarming mutation entries. THE SCHEME DECIDES,
// NEVER THE PORT: a client following http://host:443/ speaks plain HTTP to 443,
// and https://host:80/ is a TLS target whose failure is real.
func plaintext(parsed *url.URL) bool {
	return parsed.Scheme == "http"
}

// addressed says the target names its host by an IP address rather than a name
// - OBS202. Worked out once here, like plaintext, and handed to the probes: a pip
// on truststore before urllib3 2 cannot open https to an address at all.
func addressed(parsed *url.URL) bool {
	_, err := netip.ParseAddr(parsed.Hostname())
	return err == nil
}

// portOf is the port this run will try, from the URL or from its scheme.
//
// A URL WITHOUT A PORT IS THE ORDINARY CASE and the scheme is what decides it.
// Guessing wrong here would mean connecting somewhere the user did not ask
// about, so the two schemes this program accepts are the two named below and
// there is no third default.
// THE RANGE IS GUARANTEED BY readTarget AND IS NOT RE-CHECKED HERE. A second
// check would be a second place where the same rule lives, and the one that
// matters is the one standing between a person's typing and a finding.
func portOf(parsed *url.URL) int {
	if explicit := parsed.Port(); explicit != "" {
		if port, err := strconv.Atoi(explicit); err == nil {
			return port
		}
	}
	if parsed.Scheme == "http" {
		return 80
	}
	return 443
}
