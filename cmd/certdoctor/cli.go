package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	certdoctor "github.com/donislawdev/certdoctor"
	"github.com/donislawdev/certdoctor/internal/adapter/dns"
	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/adapter/pac"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/adapter/render"
	"github.com/donislawdev/certdoctor/internal/adapter/tcp"
	"github.com/donislawdev/certdoctor/internal/app/run"
	"github.com/donislawdev/certdoctor/internal/core/allowed"
	"github.com/donislawdev/certdoctor/internal/core/dnsmsg"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	corehandshake "github.com/donislawdev/certdoctor/internal/core/handshake"
	"github.com/donislawdev/certdoctor/internal/core/idna"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/resolve"
	coretcp "github.com/donislawdev/certdoctor/internal/core/tcp"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

const (
	toolName    = certdoctor.Name
	toolVersion = certdoctor.Version
)

// environment is everything outside this process that a run may look at,
// gathered into one value that tests supply themselves.
//
// It exists so that the whole command line can be exercised without a terminal,
// without a clock and above all without a file system. The fuzz target over the
// command line depends on that last one: fuzzing a program that can create
// files is fuzzing a program that will eventually create a surprising one.
type environment struct {
	stdout io.Writer
	stderr io.Writer
	// capability answers what the report destination can render, given whether
	// colour was refused on the command line.
	capability func(noColorRequested bool) render.Capability
	now        func() time.Time
	platform   report.Platform
	privilege  report.PrivilegeLevel
	// home is this account's own directory, used for ONE question: whether a
	// remediation command needs elevated rights, because a store outside it
	// belongs to every account on the machine. It is a seam for the same reason
	// the clock is - a test reading the real one would answer differently on
	// somebody else's machine. Empty is a legitimate value and L5 answers it in
	// the safe direction, which is "assume elevation is needed".
	home string
	// lookupEnv is how L0 sees this machine's environment. It is a seam for the
	// same reason the clock is: a test reading the real environment would pass
	// or fail depending on whose machine it ran on, and the one variable that
	// would change its mind is exactly the sort this layer reports.
	lookupEnv func(name string) (string, bool)
	// writeFile puts a finished report at a path the user named. With
	// saveCertificate below, it is the only way this package writes to the file
	// system.
	writeFile func(path string, data []byte) error
	// checkCertificate and saveCertificate are --save-ca (ADR166): the first
	// asks, before the first connection, whether a path may hold the saved
	// certificate, and the second writes it there, asking again first. Both go
	// through the one file allowed to write. A world that leaves them nil
	// refuses --save-ca before the run rather than diagnosing without saving.
	checkCertificate func(path string, keep []output.Kept) error
	saveCertificate  func(path string, data []byte, keep []output.Kept) error
	// openFile opens a file a person named - the saved report --from names, a
	// tool's input - through the guarded file port, with the limit of what the
	// file is meant to be (ADR141 point 9). Reading a file a person named is
	// the one other thing this package does with a file.
	openFile func(limit int64) file.Source
	// stdin hands over standard input for --from - and for a tool. When it is
	// a terminal the answer is errNothingPiped - nobody pipes a report into
	// one, and waiting for it to be typed would look like a hang - with the
	// terminal beside it, which a tool reads one pasted line from (ADR141
	// point 2). A nil reader beside the error is a build with no terminal.
	stdin func() (io.Reader, error)
	// keys switches the terminal stdin handed over to hand over every key as
	// it is pressed, without showing it, for a pasted line longer than the
	// terminal's line mode takes (ADR143). It answers false for anything that is
	// not such a terminal - and on Windows, whose console takes a long line, for
	// everything. Nil is a build that never switches.
	keys func(io.Reader) (keyTerminal, bool)

	// nameservers enumerates the resolvers this machine is configured to use.
	//
	// IT IS CALLED BEFORE THE WALK AND NOT INSIDE L1, and that ordering is
	// forced by masking: a pseudonym is issued once per report, so the redaction
	// has to be told about every resolver address before the first one can appear
	// anywhere - ADR32. It also has to happen before the allowed set is built,
	// because a query to a resolver nobody allowed is a query dial.Guarded
	// refuses.
	//
	// A nil one is legal and means this build has no way to look, which L1
	// reports as unknown with a reason rather than as a machine with no DNS.
	nameservers func() (dns.Nameservers, error)
	// systemProxy reads the places THIS PLATFORM keeps proxy configuration in -
	// the Internet Settings and WinHTTP views on Windows, scutil on macOS, and
	// nothing at all on Linux, which has no such place.
	//
	// THE ENVIRONMENT STACK IS DELIBERATELY NOT BEHIND THIS SEAM. It is a stack
	// like the others, but reading it needs no platform code: lookupEnv above is
	// already the seam for that, and putting both behind one port would mean a
	// test could not fix one without inventing the other.
	//
	// IT TAKES A CONTEXT BECAUSE ONE PLATFORM RUNS SOMEBODY ELSE'S PROCESS to
	// answer. That call belongs inside L2's share of the budget, so the port is
	// asked during the walk rather than before it.
	systemProxy func(ctx context.Context) []proxy.Lens
	// discover asks Windows where its network's automatic configuration script
	// is - D29. It is nil on every other platform and in every test world that
	// does not set it, and nil means L2 says discovery was not performed.
	discover func(ctx context.Context) proxy.Discovery
	// evaluateScript builds L2's way of resolving one automatic configuration
	// script: fetching it, and running it inside the sandbox.
	//
	// IT TAKES THE ALLOWED SET for the reason exchange and connect take it - the
	// set is built from what THIS run derived, and a fetcher holding a set
	// assembled elsewhere is a guard checking something other than what is
	// dialled. It takes the target as well, because a PAC file is asked about
	// one URL and answers about that URL, and this seam is built before the
	// walk while the answer is needed during it.
	//
	// IT TAKES THE RESOLVERS TOO, AND THEY ARE THE ONES L1 ASKS RATHER THAN A
	// LIST OF ITS OWN. A PAC file may call dnsResolve, isResolvable or isInNet,
	// and answering those needs somewhere to ask. Handing over ToAsk means one
	// document cannot hold two different notions of which resolvers this machine
	// uses - the trimming, the ordering and the platform fallbacks are decided
	// once, where L1 decides them, and this seam consumes that answer rather than
	// working out a second one.
	//
	// A nil one is legal and L2 reports every script as unfetched with a
	// sentence saying the gap is ours - never as a machine with no script.
	evaluateScript func(targets *allowed.Targets, resolvers []string, targetURL, targetHost string) proxy.Evaluate
	// challengeProxy builds L2's way of asking one proxy whether it wants
	// credentials.
	//
	// IT TAKES THE ALLOWED SET for the reason every port beside it does, and here
	// the timing is the whole difference: the set it is handed is WIDENED during
	// the walk, between L2's reading and L2's asking, so this closure has to hold
	// the set itself rather than a copy of what was in it when the wiring was
	// built.
	//
	// A nil one is legal and L2 reports every endpoint as unasked with a sentence
	// saying the gap is ours - never as a proxy that let this run through.
	challengeProxy func(targets *allowed.Targets, perEndpoint time.Duration) proxy.ChallengeAsk
	// trustProbes are the L5 probes, built with a file port of their own because
	// the files they read are a different size class from a resolver config.
	// target is what the entry point worked out about the address once: whether
	// it is an IP address - OBS202 - and the URL pip's trusted-host is matched
	// against - ADR169.
	trustProbes func(target probe.Target) map[string]trust.Probe
	// sources reads what this machine records about WHERE it looks names up.
	//
	// A nil one, and an error, both mean the same thing to the layer: nothing was
	// declared. That is deliberate - on Windows there is no such file at all, and
	// on alpine there is none either, so "absent" is the common case rather than
	// the broken one and must not read as a failure of the run.
	sources func() (resolve.NameSources, error)
	// exchange builds the way L1 sends a query, given the set of places this run
	// may connect to.
	//
	// It takes the set rather than closing over one, because the set is built
	// from what this particular run derived - the target, then this machine's
	// resolvers - and handing the dialler a set assembled elsewhere is how a
	// guard ends up checking against something other than what is dialled.
	exchange func(*allowed.Targets) resolve.Exchange
	// connect builds the way L3 opens a connection, given the same set. It is a
	// seam for the same reason exchange is: a test that really dialled would
	// pass or fail depending on whose network it ran on.
	connect func(*allowed.Targets) coretcp.Connect
	// system builds the second lens: the platform asked the way any other program
	// on this machine would ask it.
	//
	// It takes the set for the same reason exchange does, and it matters more
	// here: this dialler is handed to net.Resolver, which decides on its own how
	// many addresses to try and in what order, so the only thing standing between
	// it and an address nobody derived is the set built for THIS run.
	//
	// A nil one is legal and means the run holds one lens. The layer says so in
	// its own sentence rather than leaving a reader to count views.
	system func(*allowed.Targets) resolve.SystemLookup
	// shake builds the way L4 completes a handshake, given the same set. It is a
	// seam for the same reason connect is: a test that really hand shook would
	// pass or fail depending on whose network it ran on.
	//
	// A nil one is legal and means this build has no way to hand shake, which L4
	// reports as unknown with a reason rather than as a server that refused.
	shake func(*allowed.Targets) corehandshake.Shake
	// queryID picks the identifier of one DNS query. Unpredictable in the real
	// build, because that is the only thing making an off-path answer detectable.
	queryID func() uint16
}

// execute runs one command line from beginning to end and returns the code the
// process ends with.
//
// STANDARD OUTPUT IS WRITTEN ONCE, AT THE VERY END, OR NOT AT ALL. Every path
// that does not produce a complete report returns before touching it. A script
// that redirected standard output into a file gets an empty file rather than
// half a report, because half a report looks exactly like a whole one to
// whatever reads it next.
func execute(ctx context.Context, args []string, env environment) exitcode.Code {
	// A TOOL IS THE FIRST WORD OR NOTHING (ADR141 point 1). It cannot be read
	// as a target: a target needs http:// or https://, so "tool" never was one.
	if len(args) > 0 && args[0] == "tool" {
		return runTool(args[1:], env)
	}
	o, parseFault := parse(args)
	if parseFault != nil {
		return complain(env, parseFault)
	}
	if code, handled := answerMetaSwitch(o, env); handled {
		return code
	}
	if o.given["from"] {
		return rewrite(o, env)
	}
	return diagnose(ctx, o, env)
}

// diagnose is the path that produces a report: work out what to look at, walk
// the layers, check the result against its own rules, render it, deliver it.
func diagnose(ctx context.Context, o *options, env environment) exitcode.Code {
	// parsed is the spelling that goes on the wire and typed is the one the
	// person wrote. They are the same for every ASCII name.
	parsed, typed, targetFault := readTarget(o)
	if targetFault != nil {
		return complain(env, targetFault)
	}
	saving, saveFault := prepareSave(o, env)
	if saveFault != nil {
		return complain(env, saveFault)
	}

	// THE ORDER OF THE NEXT FOUR LINES IS THE WHOLE OF THE L1 WIRING AND IT IS
	// NOT FREE. The resolvers have to be known before the masking is built, so a
	// pseudonym covers every address that can appear. The masking has to exist
	// before the target is reduced. The allowed set has to be complete before
	// anything can be dialled. Swapping any pair produces a run that looks
	// correct and either leaks an address or refuses every query.
	found, foundErr := enumerate(env)
	// THE REPORT SHOWS WHAT THE PERSON TYPED, and the masking is told about both
	// spellings. Showing the converted form would put a URL nobody wrote at the
	// top of the document; masking only the typed one would let the xn-- form
	// walk out through L1's rows under --redact, which is the same host by
	// another name and the whole point of that switch.
	redaction := redactionFor(o, parsed, found)
	shown, removed := redaction.Target(typed.String())
	targets := allowedTargets(parsed, found, o.pacURL)

	finished, walkFault := walk(ctx, o, env, targetReduction{target: shown, removed: removed}, redaction, found,
		run.Wiring{
			Environment: env.lookupEnv,
			Resolution:  resolutionInput(o, env, parsed, found, foundErr, targets),
			Proxy:       proxyInput(o, env, parsed, targets, found),
			Reach:       reachInput(o, env, parsed, targets),
			Handshake:   handshakeInput(o, env, parsed, targets),
			Trust:       trustInput(o, env, parsed, saving.port()),
			Authorise:   authoriser(parsed, targets),
			// THE TWO PROXY WIDENINGS ARE SEPARATE CLOSURES BECAUSE THEY ARE
			// SEPARATE DERIVATIONS - inviolable rule 16 lists a PAC address and
			// a proxy as two of its five, and the set records which one let each
			// entry in. One closure serving both would have to guess.
			AuthoriseScripts: scriptAuthoriser(targets),
			AuthoriseProxies: proxyAuthoriser(targets),
		})
	if walkFault != nil {
		saving.tellBeside(env)
		return complain(env, walkFault)
	}

	document, renderFault := renderReport(o, env, finished)
	if renderFault != nil {
		saving.tellBeside(env)
		return complain(env, renderFault)
	}
	deliverFault := deliver(o, env, document)
	unsaved := saving.tell(env, &finished)
	if deliverFault != nil {
		return complain(env, deliverFault)
	}
	if unsaved != nil {
		return complain(env, unsaved)
	}
	return finished.Verdict.ExitCode
}

// walk runs the layers and hands back a report that has already been checked
// against its own invariants.
//
// The check happens here rather than at the point of printing, so that there is
// no arrangement of this file in which an unchecked report reaches a renderer. A
// verdict that disagrees with the rows beneath it is an internal failure, never
// something to print and let the reader sort out.
func walk(ctx context.Context, o *options, env environment, shown targetReduction, redaction *redact.Redaction,
	found dns.Nameservers, wiring run.Wiring) (report.Report, *fault) {
	finished, err := run.Execute(ctx, run.Options{
		Tool:        report.Tool{Name: toolName, Version: toolVersion},
		Target:      shown.target,
		Platform:    env.platform,
		Privilege:   env.privilege,
		Redaction:   redaction,
		Budget:      budget(o.timeout),
		LayerBudget: budget(o.probeTimeout),
		Now:         env.now,
		Layers:      run.Wire(wiring),
		Notes:       pendingNotes(shown, env.privilege, found, wiring.Trust.Probes),
	})
	if err != nil {
		if ctx.Err() != nil {
			return report.Report{}, &fault{exitcode.Interrupted, "interrupted before the run finished"}
		}
		return report.Report{}, &fault{exitcode.Runtime, err.Error()}
	}
	if err := report.Validate(finished); err != nil {
		return report.Report{}, &fault{exitcode.Runtime,
			fmt.Sprintf("the assembled report failed its own checks and was not printed:\n%v", err)}
	}
	return finished, nil
}

// answerMetaSwitch handles the switches that describe the tool rather than a
// machine. Each of them is a complete answer, so each writes to standard output
// and ends successfully - unless that write fails, which say reports.
func answerMetaSwitch(o *options, env environment) (exitcode.Code, bool) {
	var text string
	switch {
	case o.showHelp:
		text = helpText()
	case o.showVersion:
		text = versionText()
	case o.showLicense:
		// The GPL first, because it is the licence of this program, and then
		// the notices that the third party code in it asks to travel with
		// every copy.
		text = certdoctor.License + "\n" + certdoctor.Notices
	default:
		return exitcode.OK, false
	}
	return say(env, text), true
}

// say writes a text about this program - help, version, licence, the list of
// tools - to standard output. A write that fails is said on standard error and
// ends with IO, the way a report that could not be delivered does: otherwise
// `certdoctor --license > file` on a full disk ends 0 with half a file
// (OBS255).
func say(env environment, text string) exitcode.Code {
	if _, err := io.WriteString(env.stdout, text); err != nil {
		return complain(env, &fault{exitcode.IO, fmt.Sprintf("standard output could not be written: %v", err)})
	}
	return exitcode.OK
}

// complain writes the reason to the log channel and returns its code. It never
// touches standard output.
//
// THE MESSAGE GOES THROUGH THE CREDENTIAL FLOOR, AND HERE RATHER THAN AT THE
// FOUR PLACES THAT BUILD ONE - inviolable rule 17, which says credentials reach
// neither the report nor the log whatever --redact was asked for. Measured
// 2026-09-03 on the binary, before this line existed:
//
//	certdoctor: "https://bob:hunter2@example.com:99999" asks for port 99999...
//	certdoctor: "ftp://bob:hunter2@x" has no http:// or https:// scheme...
//	                                     ...for example "https://ftp://bob:hunter2@x"
//	certdoctor: unexpected extra argument "https://bob:hunter2@b.example"...
//
// while the SAME RUN masked the same URL correctly in the report itself. One
// path masked and the other did not.
//
// IT IS ONE PLACE BECAUSE THE ALTERNATIVE IS FOUR AND GROWING. A rule applied at
// call sites is a rule the next fault forgets, and this one is written down as
// inviolable. It also catches what no call site could: the parse error Go
// itself returns embeds the URL a second time, so masking our own argument would
// have left the password standing in the same sentence.
//
// Text rather than Target, and the difference decides whether this works. Target
// masks a URL BY POSITION and answers Placeholder for anything it cannot parse -
// which is most of a message. Text applies the credential floor to text of any
// shape, finding user info wherever it sits, which is what a finished sentence
// is.
func complain(env environment, f *fault) exitcode.Code {
	fmt.Fprintf(env.stderr, "%s: %s\n", toolName, redact.New(redact.Credentials).Text(f.message))
	return f.code
}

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

// enumerate asks this machine which resolvers it uses, tolerating a build that
// has no way to look.
//
// A nil port is not silently an empty list. An empty list means "this machine
// lists no resolver", which is a statement about somebody's machine, and a build
// that could not look has no business making it.
func enumerate(env environment) (dns.Nameservers, error) {
	if env.nameservers == nil {
		return dns.Nameservers{}, errors.New("this build has no way to enumerate the resolvers this machine uses")
	}
	return env.nameservers()
}

// redactionFor builds the one masking the whole report will use.
//
// THE TARGET HOST IS HANDED OVER AS SENSITIVE, AND ADR26 IS WHY. Masking finds a
// host inside a URL by pattern, which covered every host in this report until L1
// - that layer reports a BARE name in a field of its own, and no pattern finds
// those without guessing which dotted words are names. This is the one host we
// never have to guess about, so it is handed over by name.
//
// EVERY RESOLVER GOES OVER TOO, AS A DIFFERENT KIND - ADR32. An address the
// target resolved to is the answer somebody came for and stays visible. A
// resolver address is infrastructure: it does not say why anything is broken, it
// says what the machines in somebody's network are called, and the person
// reaching for --redact is the one about to paste this into a ticket.
//
// THE WIDER LIST IS USED, not the one L1 will ask. A resolver written down on
// this machine and not currently in use is still an internal address, and it can
// still reach the report - the layer names the ones it asked, and the enumeration
// names where the list came from.
//
// Both go over in both modes. Names are only masked under Everything, so this
// costs nothing in the weaker one, and a conditional here would be a second place
// where the mode decides something.
// THE HOST HANDED OVER IS THE ONE THAT GOES ON THE WIRE, AND THE TYPED SPELLING
// NEEDS NOTHING - which is the opposite of what it looks like and was MEASURED
// rather than reasoned, 2026-08-26. An international name reaches the report
// twice: the typed spelling inside the target URL at the top, and the A-label
// bare in every row of L1. Only the second needs naming here, because a bare
// name is precisely what no pattern can find - ADR26 - while the one inside a
// URL is found by the pattern rule whether or not anybody registered it.
//
// The obvious-looking second registration was written, and then a deliberate
// break of it changed nothing: with it removed, --redact still left neither
// spelling anywhere in the document. It was caution that decided nothing, which
// is the shape the mutation register keeps finding in this tree, so it is not
// here. If a surface ever prints the TYPED name bare - a note about the
// conversion would be one - this becomes wrong and that surface must add it.
func redactionFor(o *options, parsed *url.URL, found dns.Nameservers) *redact.Redaction {
	mode := redact.Credentials
	if o.redact {
		mode = redact.Everything
	}
	sensitive := make([]redact.Sensitive, 0, len(found.Known)+1)
	sensitive = append(sensitive, redact.Host(parsed.Hostname()))
	for _, resolver := range found.Known {
		sensitive = append(sensitive, redact.Resolver(resolver))
	}
	return redact.New(mode, sensitive...)
}

// allowedTargets builds the finite set of places this run may connect to.
//
// INVIOLABLE RULE 16, ASSEMBLED IN THE ONE PLACE THAT KNOWS WHAT THE USER ASKED.
// Two of the five permitted derivations are available this early: the target
// itself, and the resolvers this machine records. The addresses the target
// resolves to are a third and they arrive during the walk - nothing dials them
// yet, so adding them here would be an entry with no consumer.
//
// The set is built from the WIDER resolver list on purpose. A query goes only to
// the narrower one, so every address dialled is certain to be in here, and the
// difference between the two lists cannot turn into a refusal on a working
// machine.
func allowedTargets(parsed *url.URL, found dns.Nameservers, pacURL string) *allowed.Targets {
	targets := allowed.New()
	// The error is ignored on purpose and only here: Allow refuses an empty
	// target, and readTarget has already refused a URL with no host.
	_ = targets.Allow(parsed.Host, allowed.ReasonTarget)

	for _, resolver := range found.Known {
		address, err := dns.Target(resolver)
		if err != nil {
			// Something that is not an address cannot be dialled, so leaving it
			// out of the set changes nothing about what this run can reach. It is
			// not swallowed either: L1 asks it anyway and reports the refusal in
			// its own row, which is where a reader would look for it.
			continue
		}
		_ = targets.Allow(address, allowed.ReasonResolver)

		// AND THE SAME ADDRESS SPELLED THE WAY THE PLATFORM WILL SPELL IT - ADR34.
		// Go joins the raw token from resolv.conf with the port, so a machine
		// writing "2001:0DB8::1" makes it ask for a string our canonical form does
		// not match, and the guard would refuse a resolver that is answering
		// (S11, OBS54). It goes in only for a token that PARSES, deliberately:
		// Go's own reader skips a nameserver line that is not an address, so the
		// raw form of a broken token is a place nobody will ever dial.
		if raw := dns.RawTarget(resolver); raw != address {
			_ = targets.Allow(raw, allowed.ReasonResolver)
		}
	}

	// THE FIFTH DERIVATION RULE 16 PERMITS, AND THE ONLY ONE THAT ARRIVES FROM
	// THE COMMAND LINE. A script address the user typed is on the same footing
	// as the target itself - they asked about it - so it goes in here, before
	// the walk, rather than being widened during it. A script address read off
	// this MACHINE is a different question and is not here: that one is not
	// resolved in this slice.
	//
	// THE ERROR IS DROPPED BECAUSE checkPACScript ALREADY REFUSED IT. An address
	// pac.Target cannot spell is a usage error the run ended on, so by this line
	// there is either no address or a good one - and both sides go through that
	// same function, which is what keeps the string here identical to the one
	// the transport will dial.
	if pacURL != "" {
		if script, err := pac.Target(pacURL); err == nil {
			_ = targets.Allow(script, allowed.ReasonPACFile)
		}
	}

	// A machine that lists no resolver still has one, and it is the one the
	// platform falls back to - ADR34. Adding these only when the list is empty
	// keeps the set as narrow as the measurement requires: a machine with its own
	// resolver never sends the platform to loopback, so an entry for it would
	// widen what this program may reach for no reason anybody measured.
	if len(found.Known) == 0 {
		for _, fallback := range dns.PlatformFallbackResolvers() {
			_ = targets.Allow(fallback, allowed.ReasonResolver)
		}
	}
	return targets
}

// nameSources asks the environment where this machine looks names up, and
// answers "nothing was declared" for every way of not knowing.
//
// THE ERROR IS DROPPED ON PURPOSE AND ONLY HERE. A missing nsswitch.conf is the
// normal state of a Windows machine and of alpine, so turning it into a failure
// would put a broken run in front of somebody whose machine is fine. What the
// layer needs is the distinction between "this file said files and dns" and
// "nothing said anything", and the zero value carries the second one exactly.
func nameSources(env environment) (resolve.NameSources, error) {
	if env.sources == nil {
		return resolve.NameSources{}, nil
	}
	sources, err := env.sources()
	if errors.Is(err, fs.ErrNotExist) {
		// THE ONE FAILURE THAT IS NOT ONE. Windows has no such file and neither
		// does alpine, so absence is the ordinary state of a working machine and
		// must not read as something going wrong.
		return resolve.NameSources{}, nil
	}
	return sources, err
}

// resolutionInput assembles everything L1 needs for one walk.
func resolutionInput(o *options, env environment, parsed *url.URL, found dns.Nameservers, foundErr error,
	targets *allowed.Targets) resolve.Input {
	var exchange resolve.Exchange
	if env.exchange != nil {
		exchange = env.exchange(targets)
	}
	sources, sourcesErr := nameSources(env)
	var system resolve.SystemLookup
	if env.system != nil {
		// THE ONE LENS THAT GETS A FROZEN COPY, AND THE ONE READ FROM GOROUTINES
		// THIS PROGRAM DID NOT START. net.Resolver calls the dialler behind this
		// lens from goroutines of its own, and they outlive the lookup - so the
		// read can land while L1's closure is widening the live set with the
		// addresses it has just found, which in Go is a fatal error recover does
		// not catch.
		//
		// IT LOSES NOTHING: this lens only ever dials this machine's resolvers,
		// and they are in the set before the walk starts. The other three lenses
		// keep the live set on purpose - L3 and L4 must see the addresses L1
		// authorised, and a copy would have this run refuse the very target the
		// user typed, by its own guard.
		system = env.system(targets.Freeze())
	}
	return resolve.Input{
		// THE RAW HOST, NOT run.Options.Target. That field carries the target
		// after masking, so a layer fed from it would spend the run under
		// --redact resolving the literal name [host-1]. A test pins this.
		Name:           parsed.Hostname(),
		Resolvers:      found.ToAsk,
		ResolversFrom:  found.From,
		ResolversError: foundErr,
		Exchange:       exchange,
		System:         system,
		Sources:        sources,
		SourcesError:   sourcesErr,
		QueryID:        env.queryID,
		Now:            env.now,
		PerQuery:       budget(o.probeTimeout),
	}
}

// reachInput is everything L3 was given, except the addresses - those do not
// exist until L1 has run, and the orchestrator supplies them.
func reachInput(o *options, env environment, parsed *url.URL, targets *allowed.Targets) coretcp.Input {
	var connect coretcp.Connect
	if env.connect != nil {
		connect = env.connect(targets)
	}
	return coretcp.Input{
		Port:       portOf(parsed),
		Connect:    connect,
		Now:        env.now,
		PerAddress: budget(o.probeTimeout),
	}
}

// handshakeInput is everything L4 was given, except the addresses - those are
// the ones L3 reached, and the orchestrator supplies them.
func handshakeInput(o *options, env environment, parsed *url.URL, targets *allowed.Targets) corehandshake.Input {
	var shake corehandshake.Shake
	if env.shake != nil {
		shake = env.shake(targets)
	}
	return corehandshake.Input{
		Port: portOf(parsed),
		// THE RAW HOST, EXACTLY AS THE USER TYPED IT, and never the reduced one.
		// This name goes out in SNI and decides which certificate the server
		// chooses. Feeding it the masked target would ask every server for a
		// certificate issued to [host-1] - the same trap resolutionInput records
		// one layer up, arriving here through a different field. A test pins it.
		ServerName: parsed.Hostname(),
		Plaintext:  plaintext(parsed),
		Shake:      shake,
		Now:        env.now,
		PerAddress: budget(o.probeTimeout),
	}
}

// authoriser widens the allowed set by the addresses the target resolved to -
// the third of the five derivations rule 16 permits, and the first that cannot
// be known before the run starts.
//
// IT JOINS THE PORT HERE, in the one place that knows what the user asked for.
// The set compares strings, so the address it holds has to be spelled exactly as
// the dialler will spell it - which is why both sides go through tcp.Target
// rather than joining a host and a port twice.
//
// AN ADDRESS THAT WILL NOT PARSE IS LEFT OUT rather than swallowed: nothing can
// dial it, so leaving it out changes nothing about what this run can reach, and
// L3 still produces a row saying it was refused.
func authoriser(parsed *url.URL, targets *allowed.Targets) func([]string) {
	port := portOf(parsed)
	return func(addresses []string) {
		for _, address := range addresses {
			dialable, err := tcp.Target(address, port)
			if err != nil {
				continue
			}
			_ = targets.Allow(dialable, allowed.ReasonResolvedAddress)
		}
	}
}

// scriptAuthoriser widens the allowed set by the automatic configuration scripts
// this machine names - the fifth of the five derivations rule 16 permits, met
// from the side the entry point cannot see before the walk.
//
// THE ONE THE USER TYPED IS ALREADY IN, put there by allowedTargets before any
// layer ran, because a script somebody asked about stands on the same footing as
// the target itself. This closure is for the other kind: an AutoConfigURL read
// out of a Windows stack, which nothing can know until L2 has read that stack.
//
// AN ADDRESS THAT WILL NOT PARSE IS LEFT OUT rather than swallowed, exactly as
// authoriser leaves out an address that is not one. Both sides go through
// pac.Target, so the string in the set is the string the transport will dial -
// two spellings would mean either a refusal on a machine where everything works
// or a fetch nothing checked.
func scriptAuthoriser(targets *allowed.Targets) func([]string) {
	return func(scripts []string) {
		for _, script := range scripts {
			dialable, err := pac.Target(script)
			if err != nil {
				continue
			}
			_ = targets.Allow(dialable, allowed.ReasonPACFile)
		}
	}
}

// proxyAuthoriser widens the allowed set by the proxies this URL goes through -
// the fourth of the five derivations rule 16 permits, and the second that cannot
// be known before the run starts.
//
// NO PORT IS JOINED HERE AND THAT IS THE DIFFERENCE FROM authoriser. An address
// a name resolved to has no port until this program supplies one, so that join
// belongs where the question was read. A proxy arrives from a configuration or
// from a script already carrying its own, and L2 has already settled what to do
// with an entry that carries none - it declines to ask it, and says so in a row,
// rather than guessing a port the vendors do not agree on.
func proxyAuthoriser(targets *allowed.Targets) func([]string) {
	return func(endpoints []string) {
		for _, endpoint := range endpoints {
			_ = targets.Allow(endpoint, allowed.ReasonProxy)
		}
	}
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

// standingNotes are the shortfalls this build has no matter what it is asked to
// do.
//
// Each entry names one thing that is not built or not established, and each
// disappears the day that thing arrives - this list is meant to shrink to
// nothing. An empty notes array claims the run held nothing back, so these are
// not decoration: they are what will make that claim mean something when it is
// finally true.
// The blanket note that used to head this list is GONE, and its removal is the
// point rather than a tidy-up. It read "no diagnostic layer is implemented yet",
// which stopped being true the day L0 started reading this machine's context. A
// note kept past the arrival of the thing it announced is worse than no note:
// it teaches people that notes are boilerplate, and then the one that mattered
// goes unread with the rest. What it used to say is now COUNTED rather than
// asserted - the verdict names how many layers could not be assessed, and each
// of those layers says so in its own row, with a reason.
var standingNotes = []report.Note{
	{
		Kind:   report.NoteUndetermined,
		Field:  "run.platform.container",
		Detail: "certdoctor does not detect containers yet, so this is left empty rather than answered no",
	},
	// THE REPORT COVERS THE MACHINE IT RAN ON AND SAYS SO HERE, since ADR108
	// took the container layer out of it. L6 used to stand in every run as
	// UNKNOWN "not implemented", which said this too and also kept every healthy
	// run from ending with code 0. --in, --image and --compare are refused with
	// a reason when somebody asks. This note goes when L6 comes back.
	{
		Kind:  report.NoteNotImplemented,
		Field: "layers",
		Detail: "diagnosis from inside a container is not built yet, so this report covers the machine it ran on " +
			"and nothing else - to look inside a container, run certdoctor there",
	},
	// THE DOCUMENT SAYS OUT LOUD THAT IT IS NOT STABLE YET, and it says it HERE
	// rather than only in a document nobody reading --json will ever open.
	//
	// The schema moved three times in one day - a field for silence, a field for
	// the divergence of the two views, a seventh reason - and every one of those
	// was the right call precisely because nothing is released. A consumer who
	// pins this version has no way to know that from the number alone, and
	// finding out from a broken pipeline is the expensive way to be told.
	//
	// IT DISAPPEARS AT 1.0.0, and that is the whole design: a note that never
	// goes away teaches people that notes are boilerplate, and then the one that
	// mattered goes unread with the rest. It points at CHANGELOG.md, where every
	// change to the document is marked [contract], because the technical
	// changelog is not part of the repository and nobody reading --json can
	// open it.
	{
		Kind:  report.NoteUndetermined,
		Field: "schema_version",
		Detail: "this schema is still moving and will keep moving until certdoctor reaches 1.0.0 - " +
			"pin this version only if you are prepared to update, and read CHANGELOG.md before you do",
	},
}

// pendingNotes is the standing list plus whatever this particular invocation
// added to it.
func pendingNotes(shown targetReduction, privilege report.PrivilegeLevel, found dns.Nameservers,
	probes map[string]trust.Probe) []report.Note {
	notes := append([]report.Note{}, standingNotes...)
	notes = append(notes, trustCoverageNote(probes))
	if note, trimmed := resolverTrimNote(found); trimmed {
		notes = append(notes, note)
	}
	// An unknown privilege level is a legitimate answer and it is also the one
	// that makes a later comparison of two reports meaningless, so it is never
	// left to be noticed in the field alone. When the level IS established this
	// note disappears - a note that never goes away teaches people to skip
	// notes, and then the one that mattered goes with them.
	if privilege == report.PrivilegeUnknown {
		notes = append(notes, report.Note{
			Kind:   report.NoteUndetermined,
			Field:  "run.privilege_level",
			Detail: "the operating system did not answer when asked what privilege this process runs with, so the level is left unknown rather than guessed",
		})
	}
	if shown.removed {
		notes = append(notes, report.Note{
			Kind:  report.NoteReduced,
			Field: "run.target",
			Detail: "parts of the target were masked out of the report: user info, the values of any query parameters, " +
				"and the path, which is shown as a marker because deciding which path segments are identifiers would take a threshold nobody has measured",
		})
	}
	return notes
}

// resolverTrimNote says that this machine records resolvers this run did not
// ask, and why.
//
// WITHOUT IT THE TRIMMING IS INVISIBLE, WHICH IS THE ONE THING IT MAY NOT BE. A
// list cut to three reads exactly like a machine configured with three, and
// somebody comparing the report against their own resolv.conf would find the
// report wrong with no way to tell why. Inviolable rule 1: a run that did less
// than it promised says so.
//
// IT IS NoteSkipped RATHER THAN A NEW KIND. The vocabulary is closed and this is
// planned work that was not done - the same shape as an address the budget never
// reached - so it needs no addition to a public contract.
func resolverTrimNote(found dns.Nameservers) (report.Note, bool) {
	if found.BeyondLimit == 0 && found.Repeated == 0 {
		return report.Note{}, false
	}
	var why string
	switch {
	case found.Repeated == 0:
		why = fmt.Sprintf("%d were past the limit", found.BeyondLimit)
	case found.BeyondLimit == 0:
		why = fmt.Sprintf("%d repeated an address already on the list", found.Repeated)
	default:
		why = fmt.Sprintf("%d were past the limit and %d repeated an address already on the list",
			found.BeyondLimit, found.Repeated)
	}
	return report.Note{
		Kind:  report.NoteSkipped,
		Layer: layer.Resolution,
		Field: "findings[].name_resolution.resolver",
		Detail: fmt.Sprintf("%s names more resolvers than this run asked: %s. "+
			"This platform's own resolver reads three and no more - measured in Go's dnsconfig_unix.go and in glibc's MAXNS - "+
			"so asking a fourth would compare this report against a lens that could never have asked it",
			found.From, why),
	}, true
}

// renderReport turns the report into the bytes that will be delivered.
//
// It renders into memory in full before anything is delivered anywhere, and the
// machine readable document is checked against its declared schema on the way
// out. A document that does not match the contract we published is an internal
// failure: whoever parses it would get a different answer from the same run
// than we did.
func renderReport(o *options, env environment, finished report.Report) ([]byte, *fault) {
	var buffer bytes.Buffer

	if o.format == "json" {
		document, err := render.Encode(finished)
		if err != nil {
			return nil, &fault{exitcode.Runtime, fmt.Sprintf("the report could not be encoded: %v", err)}
		}
		if err := render.ValidateDocument(document); err != nil {
			return nil, &fault{exitcode.Runtime,
				fmt.Sprintf("the encoded report does not match its declared schema and was not printed:\n%v", err)}
		}
		return document, nil
	}

	// THE PAGE FORMATS PICK A RENDERER AND THEN SHARE ONE CALL, rather than each
	// getting a block with a return of its own. The sentence a run gives when a
	// renderer fails is one sentence, so it belongs in one place - and the first
	// draft of the markdown arm had already grown a second copy of it, which is
	// the shape this tree keeps measuring: one rule written twice drifts, and
	// the drift is invisible because both halves look right.
	//
	// TWO OF THE THREE TAKE NO OPTIONS AND ASK THE ENVIRONMENT NOTHING. Those
	// documents are read by whatever the person pastes them into or opens them
	// with, and none of that is knowable from here, so there is no colour to
	// decide and no glyph set to detect - which also makes them the same bytes
	// wherever they are sent, and the terminal format deliberately is not.
	//
	// THE DEFAULT ARM IS THE TERMINAL AND THE NAMED ONES ARE THE DOCUMENTS, the
	// opposite of how this read while markdown was the only page. An unknown
	// format cannot arrive here - the flag surface refuses it long before - so
	// the arm that runs when nothing matched should be the one a person at a
	// console would want, rather than a document they did not ask for.
	var page interface {
		Render(io.Writer, report.Report) error
	}

	switch o.format {
	case "md":
		page = render.Markdown{}
	case "html":
		page = render.HTML{}
	default:
		terminal := render.Terminal{}
		// Colour and glyphs are for a person at a console. A report going into a
		// file gets neither, whatever the console behind this process can do.
		if o.out == "-" {
			terminal = render.Terminal(env.capability(o.noColor))
		}
		page = terminal
	}

	if err := page.Render(&buffer, finished); err != nil {
		return nil, &fault{exitcode.Runtime, fmt.Sprintf("the report could not be rendered: %v", err)}
	}
	return buffer.Bytes(), nil
}

// deliver puts the finished bytes where they were asked for.
func deliver(o *options, env environment, document []byte) *fault {
	if o.out == "-" {
		if _, err := env.stdout.Write(document); err != nil {
			return &fault{exitcode.IO, fmt.Sprintf("the report could not be written to standard output: %v", err)}
		}
		return nil
	}
	if err := env.writeFile(o.out, document); err != nil {
		return &fault{exitcode.IO, err.Error()}
	}
	// Say where it went. Writing the file was the only thing this run did that
	// a person cannot see, and it is also the only irreversible thing this
	// program does - an existing file at that path has just been replaced. A run
	// that ended in complete silence gave no way to tell a report from a typo
	// in a path until somebody went looking for the file.
	fmt.Fprintf(env.stderr, "%s: report written to %s, %d bytes\n", toolName, o.out, len(document))
	return nil
}

// proxyInput is everything L2 was given.
//
// THE TWO KINDS OF STACK ARE COMPOSED HERE AND NOT INSIDE EITHER OF THEM, which
// is what internal/adapter/proxyconf says about itself: it answers about system
// stacks only, because the environment needs no platform code and a package
// pretending to own both would be reading one of them for no reason.
//
// A MISSING PLATFORM PORT IS NOT A MISSING LAYER. The environment stack is still
// read, so a build with no system reading at all still answers about the
// variables - which is exactly the shape of Linux, where there is no second
// stack to read.
func proxyInput(o *options, env environment, parsed *url.URL, targets *allowed.Targets,
	found dns.Nameservers) proxy.Input {
	var evaluate proxy.Evaluate
	if env.evaluateScript != nil {
		evaluate = env.evaluateScript(targets, found.ToAsk, parsed.String(), parsed.Hostname())
	}
	var challenge proxy.ChallengeAsk
	if env.challengeProxy != nil {
		// THE PER-ADDRESS CAP AND NOT THE LAYER'S WHOLE BUDGET, the same share
		// L3, L4 and the L5 probes are given. One proxy that accepts a
		// connection and never answers must not be able to spend everything the
		// layer had left for the ones after it.
		challenge = env.challengeProxy(targets, budget(o.probeTimeout))
	}
	return proxy.Input{
		Evaluate:  evaluate,
		Challenge: challenge,
		Discover:  env.discover,
		ScriptURL: o.pacURL,
		Lenses: func(ctx context.Context) []proxy.Lens {
			lenses := []proxy.Lens{proxy.EnvironmentLens(env.lookupEnv, machine.ProxyVariables())}
			if env.systemProxy == nil {
				return lenses
			}
			return append(lenses, env.systemProxy(ctx)...)
		},
		// THE HOST GOES IN AS IT GOES ON THE WIRE, in punycode, because that is
		// the spelling every exception list is compared against - curl documents
		// international names in that list as requiring it, and ADR57 already
		// made this program convert once, at the entry point.
		Target: proxy.Target{
			Scheme: parsed.Scheme,
			Host:   parsed.Hostname(),
			Port:   parsed.Port(),
		},
	}
}

// trustInput builds what L5 was given, minus the presented chain, which Wire
// supplies once L4 has run.
//
// A MISSING PORT PRODUCES AN EMPTY MAP RATHER THAN A PANIC, and L5 reports that
// as "nothing was asked" - our own omission named as ours, never as a machine
// with no runtimes on it.
//
// THE SAVING PORT IS HANDED OVER EVEN WITHOUT PROBES, so a run given --save-ca
// in such a build says why it saved nothing instead of saying nothing.
func trustInput(o *options, env environment, parsed *url.URL, save trust.SaveAuthority) trust.Input {
	if env.trustProbes == nil {
		return trust.Input{SaveAuthority: save}
	}
	return trust.Input{
		Plaintext:     plaintext(parsed),
		Probes:        env.trustProbes(probe.TargetOf(parsed, addressed(parsed))),
		SaveAuthority: save,
		// What a remediation command needs to know about where it will be run.
		// Both values come from this environment rather than being read inside
		// the layer, so an assessment stays reproducible from its input.
		Machine: trust.Machine{OS: env.platform.OS, Home: env.home, NodeExtraCACerts: nodeExtraCACerts(env)},
		// The clock and the per-probe cap - R-5. The cap is the layer's own
		// budget, so inside a run it never binds below the layer's deadline: each
		// family is handed everything the layer has left (ADR118), and the cap is
		// what limits one where no deadline arrives. Without the two a spent
		// budget came out as access_denied, which accuses this machine's
		// permissions of our own arithmetic.
		Now:      env.now,
		PerProbe: budget(o.probeTimeout),
	}
}

// nodeExtraCACerts is NODE_EXTRA_CA_CERTS as L0 sees it, for the one command
// that adds to the file it names - ADR111 part 7. A run with no environment
// seam has none set.
func nodeExtraCACerts(env environment) string {
	if env.lookupEnv == nil {
		return ""
	}
	value, _ := env.lookupEnv("NODE_EXTRA_CA_CERTS")
	return value
}

// trustCoverageNote says which runtimes this build is able to ask.
//
// IT REPLACED A NOTE THAT WENT STALE THE MOMENT L5 STARTED WORKING, and the
// replacement is derived rather than written. The old one said the matrix "is
// not built yet and is absent from this report" - which the binary then printed
// three lines below a matrix. That is the exact failure the comment on
// standingNotes warns about, and it was caught by running the program rather
// than by any test.
//
// DELETING IT OUTRIGHT WOULD HAVE BEEN THE OTHER MISTAKE. The matrix is real and
// it is PARTIAL: docs/20 describes thirteen runtime families and this build has
// probes for some of them. A report that showed a partial matrix and said
// nothing would be a run that did less than it promised while looking complete -
// inviolable rule 1. So the note stays and tells the truth instead, and it is
// built FROM THE REGISTRY, so the day a probe arrives this sentence changes by
// itself rather than waiting for somebody to remember it.
// The registry is a parameter so BOTH branches can be reached from a test - a
// build with no probes at all is a real state during a port to a new platform,
// and a branch nothing can execute is a branch nothing proves.
//
// AND IT IS THE REGISTRY AS WIRED, NOT AS DECLARED - ADR103. The platform's own
// store is declared everywhere and read only on Windows in this slice, so a
// note built from the declarations alone would tell a Linux reader that a family
// was asked when nobody looked - the opposite lie to the one this note replaced.
func trustCoverageNote(probes map[string]trust.Probe) report.Note {
	return coverageNoteFor(wired(trust.All(), probes))
}

// wired keeps the descriptors this run has a probe for, in registry order. A
// family whose rows another probe writes - pip's come from python's - is asked
// when that probe is wired.
func wired(descriptors []trust.Descriptor, probes map[string]trust.Probe) []trust.Descriptor {
	out := make([]trust.Descriptor, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if probes[descriptor.ID] != nil || descriptor.AskedBy != "" && probes[descriptor.AskedBy] != nil {
			out = append(out, descriptor)
		}
	}
	return out
}

func coverageNoteFor(descriptors []trust.Descriptor) report.Note {
	asked := make([]string, 0, len(descriptors))
	for _, descriptor := range descriptors {
		asked = append(asked, descriptor.Runtime)
	}
	if len(asked) == 0 {
		return report.Note{
			Kind:   report.NoteNotImplemented,
			Field:  "trust_matrix",
			Detail: "this build has no runtime probes, so the trust matrix is empty rather than complete",
		}
	}
	return report.Note{
		Kind:  report.NoteNotImplemented,
		Field: "trust_matrix",
		Detail: fmt.Sprintf(
			"the trust matrix asks only the runtimes this build has probes for (%s) - the other families are not asked yet, "+
				"so an absent runtime here means nobody looked rather than nothing was found",
			strings.Join(asked, ", ")),
	}
}
