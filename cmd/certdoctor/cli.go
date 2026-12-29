package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	certdoctor "github.com/donislawdev/certdoctor"
	"github.com/donislawdev/certdoctor/internal/adapter/dns"
	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/output"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/adapter/render"
	"github.com/donislawdev/certdoctor/internal/app/run"
	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/core/allowed"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	corehandshake "github.com/donislawdev/certdoctor/internal/core/handshake"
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
	// home is this account's own directory, used for TWO questions: whether a
	// remediation command needs elevated rights, because a store outside it
	// belongs to every account on the machine, and which segment of a path is
	// this account's name under --redact. It is a seam for the same reason
	// the clock is - a test reading the real one would answer differently on
	// somebody else's machine. Empty is a legitimate value: L5 answers it in the
	// safe direction, which is "assume elevation is needed", and the masking
	// then knows only the places every system keeps accounts in.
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
	// assistants is what "certdoctor mcp" stands on, made when that is what was
	// asked for (ADR195). Nil is a build that serves no assistant.
	assistants func() (assistantWorld, error)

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
	// programs finds the programs on PATH and what their own settings say about
	// a proxy for this target - ADR191. A nil one is legal, and L2 has no rows
	// about programs then.
	programs func(target probe.Target) proxy.Installed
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
	// So is the server for AI assistants, and for the same reason (ADR195).
	if len(args) > 0 && args[0] == assistants.Command {
		return runAssistants(ctx, args[1:], env)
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
	redaction := redactionFor(o, parsed, found, env.home)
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
func redactionFor(o *options, parsed *url.URL, found dns.Nameservers, home string) *redact.Redaction {
	mode := redact.Credentials
	if o.redact {
		mode = redact.Everything
	}
	sensitive := make([]redact.Sensitive, 0, len(found.Known)+2)
	sensitive = append(sensitive, redact.Host(parsed.Hostname()))
	for _, resolver := range found.Known {
		sensitive = append(sensitive, redact.Resolver(resolver))
	}
	return redact.New(mode, append(sensitive, redact.Home(home))...)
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

	if o.format == formatJSON {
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
	// THREE OF THE FOUR TAKE NO OPTIONS AND ASK THE ENVIRONMENT NOTHING. Those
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
	case "ticket":
		page = render.Ticket{}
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
