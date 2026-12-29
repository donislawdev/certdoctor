package run

import (
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/redact"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// mask rewrites in place everything the layers produced, and nothing else.
//
// The verdict is not masked here and MUST NOT BE, for a reason that changed
// shape on 2026-09-21 and kept its conclusion. Until then the verdict was built
// from counts of statuses and carried no text from anybody's machine. Since
// ADR99 it quotes the decisive layer - an issuer, a runtime, a proxy - and the
// order of the two phases is what keeps a redacted report redacted: masking
// runs first, assembly second, so Assess reads the rows the report is allowed
// to show and nothing else. The validator recomputes the sentence from those
// same rows and compares, so masking the sentence afterwards would be a
// difference with no cause, and building it before masking would put the raw
// name on the one line everybody reads. Both orders are pinned by a test that
// goes through Execute.
func (o Options) mask(results []report.LayerResult, notes []report.Note) {
	for i := range results {
		results[i].Detail = o.Redaction.Text(results[i].Detail)
		for j := range results[i].Findings {
			o.maskFinding(&results[i].Findings[j]) //nolint:gosec // G602: j ranges over this same slice
		}
	}
	// Notes carry no evidence today - they are written here and by the entry
	// point. They go through anyway, because the first note that quotes a path
	// or a host will be written by somebody who is not thinking about masking.
	for i := range notes {
		notes[i].Detail = o.Redaction.Text(notes[i].Detail)
	}
}

// maskFinding takes the credentials out of one finding.
//
// THE BODY IS REPLACED RATHER THAN WRITTEN THROUGH, and that is not tidiness.
// Copying the findings slice copies the POINTERS in it, so the body a layer
// handed over is the same object the report holds. Masking through that pointer
// would rewrite the layer's own evidence underneath it - harmless while layers
// are stateless, and a defect that appears the day one is not.
func (o Options) maskFinding(finding *report.Finding) {
	finding.Summary = o.Redaction.Text(finding.Summary)
	if mask, declared := maskedBodies[finding.Kind]; declared {
		mask(o.Redaction, finding)
	}
}

// maskedBodies says how each declared kind of finding gets masked.
//
// WHY A TABLE RATHER THAN A CHAIN OF nil CHECKS, and this one is paid for in
// advance rather than after the fact. The previous shape returned early when the
// body it knew about was absent, so a second kind of finding would have travelled
// the whole assembly path UNTOUCHED - the summary masked, the body not - and
// nothing anywhere would have said so. That is the exact shape of failure
// inviolable rule 17 exists to prevent, and it would have looked like working
// code.
//
// This map is walked against report.AllFindingKinds by a guard, so a kind
// declared without an entry here is a red test rather than a body nothing masks.
// It is the same construction findingBodies uses in the core, for the same
// reason.
// NEITHER ENTRY CHECKS ITS BODY FOR nil, AND THAT IS DELIBERATE. Every finding
// reaching this point has been through Finding.Breach, which refuses a finding
// whose body does not match its kind - and resultOf drops the findings of a
// layer that broke that contract before they get here. A nil check would
// therefore be a branch nothing can execute, which is the shape the mutation
// register caught twice in P3a: code that reads as caution and decides nothing.
//
// It also fails in the wrong direction. A nil body skipped quietly is evidence
// that crossed the assembly path unmasked - inviolable rule 17 - while the
// dereference is a panic the entry point already catches and maps to 1 RUNTIME.
// Loud and coded beats quiet and leaking.
var maskedBodies = map[report.FindingKind]func(*redact.Redaction, *report.Finding){
	report.FindingEnvironmentVariable: maskEnvironmentVariable,
	report.FindingNameResolution:      maskNameResolution,
	report.FindingTCPConnect:          maskTCPConnect,
	report.FindingTLSHandshake:        maskTLSHandshake,
	report.FindingTrustStore:          maskTrustStore,
	report.FindingSigningAuthority:    maskSigningAuthority,
	report.FindingProxyStack:          maskProxyStack,
	report.FindingStackDivergence:     maskStackDivergence,
	report.FindingPACScript:           maskPACScript,
	report.FindingProxyChallenge:      maskProxyChallenge,
	report.FindingProgramRoute:        maskProgramRoute,
}

// maskProgramRoute masks what came off the machine: the two proxies, the two
// paths, the setting that is named after a server, and the command that carries
// one of the proxies.
//
// THE SENTENCE IS WRITTEN AGAIN FROM THE MASKED ROW, by the one function that
// writes it. The pages for people write it once more when they join rows, so a
// setting masked one way here and another way there would name one server twice.
//
// THE CAVEATS ARE OUR OWN PROSE and name nothing off the machine, like the ones
// maskProxyChallenge leaves alone.
func maskProgramRoute(r *redact.Redaction, finding *report.Finding) {
	route := *finding.ProgramRoute
	route.Path = r.Text(route.Path)
	route.Setting = maskCommandWord(r, route.Setting)
	route.SettingFile = r.Text(route.SettingFile)
	route.Detail = r.Text(route.Detail)
	if route.Proxy != nil {
		server := maskServer(r, *route.Proxy)
		route.Proxy = &server
	}
	if route.GoesPast != nil {
		past := *route.GoesPast
		past.Server = maskServer(r, past.Server)
		route.GoesPast = &past
	}
	if route.Fix != nil {
		fix := *route.Fix
		words := strings.Split(fix.Command, " ")
		for i := range words {
			words[i] = maskCommandWord(r, words[i])
		}
		fix.Command, fix.Caveat = strings.Join(words, " "), r.Text(fix.Caveat)
		route.Fix = &fix
	}
	finding.Summary = report.ProgramRouteSaid([]string{route.Program}, route)
	finding.ProgramRoute = &route
}

// maskCommandWord masks one word of a command that names a proxy.
//
// TWO SHAPES HIDE A HOST FROM Text, which looks for one behind "://" and up to
// where the address ends. Java is given the host on its own after proxyHost=.
// And git's setting is named after the address it is for, so ".proxy" stands
// where the rest of the host would, and the whole would come out as one name.
func maskCommandWord(r *redact.Redaction, word string) string {
	if option, host, java := strings.Cut(word, "proxyHost="); java {
		return option + "proxyHost=" + r.Authority(host)
	}
	if address, git := strings.CutPrefix(word, "http.https://"); git {
		return "http." + r.Text("https://"+strings.TrimSuffix(address, ".proxy")) + ".proxy"
	}
	return r.Text(word)
}

// maskProxyChallenge is the THIRD entry that withholds a field outright, and the
// field it withholds is the same kind of thing as the other two: somebody else's
// free prose.
//
// THE ENDPOINT GOES THROUGH Authority BECAUSE IT IS A BARE "host:port", the same
// split maskProxyStack and maskPACScript make - and through the same pseudonym
// map, so a proxy this row asked, a proxy a stack named and a name from L1 all
// read as one machine rather than three.
//
// THE REALM IS WITHHELD AND THE SCHEME IS NOT, and that is the whole of this
// function's judgement. A scheme name is a token from the IANA registry -
// Basic, Digest, Negotiate, NTLM - so it is an identifier, and inviolable rule
// 19 is satisfied by printing it. A realm is free text an administrator typed
// into somebody else's proxy: routinely a company name, a site or a department,
// and no masking rule recognises prose as a machine, so Text would leave most of
// it standing in a document stamped redacted - a leak wearing a stamp.
//
// NOTHING HERE HAS TO MASK A CREDENTIAL, and that is not luck. CarriedCredentials
// is a boolean, and the value it is about was cut off where the address was read
// - ADR89 - so it never entered the structure this function is handed.
//
// THE CAVEATS ARE OUR OWN PROSE about somebody else's proxy and name nothing off
// the machine, so they are left alone.
func maskProxyChallenge(r *redact.Redaction, finding *report.Finding) {
	challenge := *finding.ProxyChallenge
	challenge.Endpoint = r.Authority(challenge.Endpoint)
	challenge.Detail = r.Text(challenge.Detail)
	challenge.Schemes = maskAuthSchemes(r, challenge.Schemes)
	finding.ProxyChallenge = &challenge
}

// maskedCopy masks every entry of a list into a list of its own.
//
// COPIED BEFORE IT IS TOUCHED: the slice in a finding is the layer's own
// evidence, and masking it in place would rewrite that evidence underneath the
// layer. NIL STAYS NIL and an empty list stays empty, because "nobody looked"
// and "looked and found none" are two different facts here - ADR20.
func maskedCopy[T any](list []T, mask func(T) T) []T {
	if list == nil {
		return nil
	}
	masked := make([]T, 0, len(list))
	for _, entry := range list {
		masked = append(masked, mask(entry))
	}
	return masked
}

// maskAuthSchemes copies before touching, for the reason maskedCopy gives.
func maskAuthSchemes(r *redact.Redaction, schemes []report.ProxyAuthScheme) []report.ProxyAuthScheme {
	return maskedCopy(schemes, func(scheme report.ProxyAuthScheme) report.ProxyAuthScheme {
		if scheme.Realm != "" && r.Mode() == redact.Everything {
			scheme.Realm = redact.Placeholder
		}
		return scheme
	})
}

// maskPACScript is the second entry that withholds a field outright rather than
// masking it, and it withholds the same KIND of thing the first one does.
//
// THE SCRIPT'S ADDRESS GOES THROUGH Text BECAUSE IT IS A URL, which is the one
// shape that rule can find a host inside. The endpoints a script names go
// through Authority instead, because a PAC directive's "host:port" arrives bare
// - the same split maskProxyStack makes between PACURL and a proxy entry, and
// the same pseudonym map for both, so a proxy named by a script and a name from
// L1 still read as one machine.
//
// THE VERBATIM ANSWER IS WITHHELD. Answer exists so a report can quote the file
// rather than our reading of it, and that is exactly what makes it unmaskable:
// it is somebody else's sentence with a bare authority inside it, so Text would
// leave the address standing in a document stamped redacted - a leak wearing a
// stamp, which is the phrase maskProxyStack uses about the exception list for
// the same reason. Nothing diagnostic is lost, because Directives carries every
// entry of that answer with its endpoint pseudonymised.
//
// THE CAVEATS ARE OUR OWN PROSE about somebody else's file and name nothing off
// the machine, so they are left alone.
func maskPACScript(r *redact.Redaction, finding *report.Finding) {
	script := *finding.PACScript
	script.URL = r.Text(script.URL)
	script.Detail = r.Text(script.Detail)
	script.Directives = maskDirectives(r, script.Directives)
	if script.Selected != nil {
		selected := maskDirective(r, *script.Selected)
		script.Selected = &selected
	}
	if script.Answer != "" && r.Mode() == redact.Everything {
		script.Answer = redact.Placeholder
	}
	script.Asked = maskAskedNames(r, script.Asked)
	finding.PACScript = &script
}

// maskAskedNames pseudonymises the hosts a PAC file sent to a resolver.
//
// THESE ARE MASKED AND NOT WITHHELD, WHICH IS THE OPPOSITE OF WHAT HAPPENS TO
// Answer THREE LINES UP, and the difference is what the field holds. An answer
// is somebody else's sentence with a bare host:port buried in its grammar, which
// no rule here recognises as a machine. These are bare host names one per entry,
// which is precisely the shape Authority handles - so the pseudonym map can do
// its job, and a reader keeps what the field is FOR: how many names left this
// machine, and whether one of them repeats.
//
// NIL STAYS NIL, empty stays empty. ADR20 governs this field the same way it
// governs the directives beside it: a script that never ran asked nothing
// because nobody looked, and that is not the same document as a script that ran
// and asked about nothing.
func maskAskedNames(r *redact.Redaction, names []string) []string {
	return maskedCopy(names, r.Authority)
}

// maskDirectives copies before touching, for the reason maskServers gives. NIL
// STAYS NIL: a script that was not fetched names no entries, and a script that
// answered DIRECT names one - ADR20 again, one row further along.
func maskDirectives(r *redact.Redaction, directives []report.PACDirective) []report.PACDirective {
	return maskedCopy(directives, func(directive report.PACDirective) report.PACDirective {
		return maskDirective(r, directive)
	})
}

// maskDirective pseudonymises the endpoint and leaves the rest. The keyword is
// a word out of the PAC grammar - "PROXY", "DIRECT" - and Recognised is a
// boolean this program set, so neither names anybody's machine.
func maskDirective(r *redact.Redaction, directive report.PACDirective) report.PACDirective {
	directive.Endpoint = r.Authority(directive.Endpoint)
	return directive
}

// maskProxyStack is the entry with the widest split so far between what goes
// through masking and what is withheld outright.
//
// THE PROXY IS INFRASTRUCTURE AND IS PSEUDONYMISED. ADR32 masks a RESOLVER's
// address for exactly this reason - it is a machine somebody's network owns
// rather than the answer the reader came for - and a proxy is the same kind of
// thing. It goes through Authority rather than Text because it arrives with no
// scheme in front of it, and through the same pseudonym map as everything else,
// so a reader of a masked report can still see that the proxy here and a name in
// L1 are one machine.
//
// THE EXCEPTION LIST IS WITHHELD RATHER THAN MASKED, AND THAT IS THE DECISION IN
// THIS FUNCTION. Its entries are wildcards, suffixes and abbreviated networks -
// "*.corp.internal", ".example.com", "169.254/16" - so there is no rule that
// recognises them as machines the way a URL's host is recognised. Masking them
// through Text would leave most of them untouched while the report says it is
// redacted, which is worse than saying nothing: it is a leak wearing a stamp.
// The diagnostic content survives, because BypassRules already carries the only
// thing a reader acts on - whether THIS target skips the proxy, under each
// runtime's reading of the list.
//
// THE CAVEATS ARE OUR OWN PROSE about somebody else's configuration and name
// nothing off the machine, so they are left alone for the reason
// maskSigningAuthority leaves the inspection body alone.
func maskProxyStack(r *redact.Redaction, finding *report.Finding) {
	stack := *finding.ProxyStack
	stack.Detail = r.Text(stack.Detail)
	stack.PACURL = r.Text(stack.PACURL)
	stack.Servers = maskServers(r, stack.Servers)
	if stack.Selected != nil {
		selected := maskServer(r, *stack.Selected)
		stack.Selected = &selected
	}
	if stack.Bypass != "" && r.Mode() == redact.Everything {
		stack.Bypass = redact.Placeholder
	}
	finding.ProxyStack = &stack
}

// maskServers copies the list before touching it, for the reason maskEach gives:
// masking in place would rewrite the layer's own evidence underneath it. NIL
// STAYS NIL, because nil and empty are two different facts here - ADR20.
func maskServers(r *redact.Redaction, servers []report.ProxyServer) []report.ProxyServer {
	return maskedCopy(servers, func(server report.ProxyServer) report.ProxyServer {
		return maskServer(r, server)
	})
}

// maskServer pseudonymises the address and leaves the rest.
//
// Protocol and Scheme are words out of a URL grammar - "http", "https", "socks"
// - and CarriedCredentials is a boolean this program set. None of the three
// names anything on anybody's network.
func maskServer(r *redact.Redaction, server report.ProxyServer) report.ProxyServer {
	server.Address = r.Authority(server.Address)
	return server
}

// maskStackDivergence is the second entry written in order to say that a body
// needs nothing masked, and the reason maskTCPConnect gives applies unchanged: a
// missing entry and a deliberate no-op look identical from outside.
//
// EVERY FIELD IN IT IS A WORD THIS PROGRAM CHOSE. The class comes from a closed
// list declared in internal/core/proxy and the stack names come from another
// one. Neither arrived from the machine being diagnosed, so there is nothing
// here that masking could protect - and replacing our own vocabulary with a
// pseudonym would take the sentence a reader pastes into a ticket.
func maskStackDivergence(*redact.Redaction, *report.Finding) {
	// Nothing in it came from the machine, so nothing is masked.
}

// maskSigningAuthority masks the borrowed names and leaves the evidence alone.
//
// WHAT GOES THROUGH MASKING. The issuer is a distinguished name out of somebody
// else's certificate, which is where a host name lives when it is not in a URL -
// the same reason maskTLSHandshake masks the subject and issuer of every row of
// the chain. The two store lists carry INSTANCE NAMES, and an instance is
// routinely a path: measured on the bench, "/usr/bin/curl", and on Windows a
// Java instance is a directory under an account's own profile.
//
// WHAT NEVER DOES. The fingerprint, for the reason maskTLSHandshake gives: it is
// the evidence inviolable rule 21 requires to travel beside any claim about
// interception, and a masked report that names an authority and withholds the
// one value proving which one is a report that accuses without evidence. The
// holding is a word from a closed list this program declares.
//
// THE SAME Redaction DOES BOTH LISTS AND THE SUMMARY, so a store named in a list
// and the same store named in its own row come out as ONE pseudonym - they are
// keyed by the real name rather than by the field they were found in.
//
// THE INSPECTION BODY IS LEFT ALONE, AND THAT IS THE SECOND DECISION IN THIS
// FUNCTION RATHER THAN AN OVERSIGHT. Neither of its two values came off this
// machine: the product name is written in our own list and the matched attribute
// is one of two literals this program chose. Masking them would replace our own
// prose with a pseudonym for our own prose - and it would take the one sentence
// the reader pastes into a ticket, in the one finding where being unable to say
// what was found makes the rest of the report pointless. What that ticket must
// not carry is the issuer and the store paths, and those are masked above.
func maskSigningAuthority(r *redact.Redaction, finding *report.Finding) {
	authority := *finding.SigningAuthority
	authority.Issuer = r.Text(authority.Issuer)
	authority.TrustingStores = maskEach(r, authority.TrustingStores)
	authority.RefusingStores = maskEach(r, authority.RefusingStores)
	finding.SigningAuthority = &authority
}

// maskEach rebuilds a list of borrowed names rather than editing it in place.
//
// THE REBUILD IS THE POINT, not the loop. The finding is a copy, but the slice
// header inside it still refers to the core's own array, so writing through it
// would rewrite the layer's evidence underneath it - the same trap maskFinding
// records for bodies, one level further in. An empty list stays an empty list
// rather than becoming nil, because the contract refuses nil there.
func maskEach(r *redact.Redaction, names []string) []string {
	masked := make([]string, 0, len(names))
	for _, name := range names {
		masked = append(masked, r.Text(name))
	}
	return masked
}

// maskTLSHandshake is the first entry that has to say YES TO SOME FIELDS AND NO
// TO OTHERS, and the split is the decision rather than the code.
//
// WHAT GOES THROUGH MASKING. A subject and an issuer are text out of somebody
// else's certificate and they routinely carry host names - a distinguished name
// is where a host name lives when it is not in a URL. The server name is the one
// WE sent in SNI, which is the host the user typed. All three are the shape
// --redact exists for.
//
// WHAT NEVER DOES, AND THIS HALF IS THE ONE WORTH DEFENDING. A fingerprint is
// the evidence inviolable rule 21 requires to travel beside any claim about
// interception - it is the answer somebody came here for, and it names no
// person, no host and no network. Masking it would leave a report that accuses a
// middlebox and withholds the one value proving it. The addresses are left alone
// for the reason maskTCPConnect gives one layer down: an address a name resolved
// to is the diagnosis, not infrastructure.
//
// The chain is rebuilt rather than written through, for the reason maskFinding
// gives: copying a findings slice copies the pointers in it, so writing through
// one would rewrite the layer's own evidence underneath it. A nil chain stays
// nil - the row that carries no chain must not grow an empty one, because those
// two are different statements (ADR45, ADR20).
func maskTLSHandshake(r *redact.Redaction, finding *report.Finding) {
	shake := *finding.TLSHandshake
	shake.ServerName = r.Text(shake.ServerName)
	shake.Chain = maskedCopy(shake.Chain, func(certificate report.Certificate) report.Certificate {
		certificate.Subject = r.Text(certificate.Subject)
		certificate.Issuer = r.Text(certificate.Issuer)
		// THE NAMES ARE HOST NAMES BY DEFINITION, so they go the same way as
		// the two above - ADR47. They are also the field most likely to carry
		// an internal name that appears nowhere else in the report, because a
		// certificate for one host routinely lists several.
		certificate.DNSNames = maskedNames(r, certificate.DNSNames)
		return certificate
	})
	finding.TLSHandshake = &shake
}

// maskedNames puts every name through masking and keeps nil as nil.
//
// The nil is not tidiness: an empty list says the certificate presents no DNS
// name, and rebuilding one for a certificate that had none would be masking
// inventing a fact - the same distinction the chain itself carries.
func maskedNames(r *redact.Redaction, names []string) []string {
	return maskedCopy(names, r.Text)
}

// maskTrustStore is the entry where the masked half is a PATH rather than a
// name, which is a first for this table.
//
// WHAT GOES THROUGH MASKING. StorePath is read off this machine and routinely
// contains the account name - a per-user keystore, a venv, a .gitconfig under
// C:\Users\<somebody>. Instance is masked for the same reason and it is easy to
// miss: for java it is a version like "jdk-25" and harmless, but for curl the
// thing that tells two instances apart IS THE PATH TO THE BINARY, so the field
// carries whatever the path carried. NotAssessed is an English sentence written
// about a store that could not be read, and the most useful such sentence names
// the file it failed on.
//
// WHAT NEVER DOES, AND THIS HALF IS THE DECISION. TrustAnchorCount is a number
// about somebody's configuration and names no person, host or network - it is
// the same call the fingerprint got one entry up, and masking it would remove
// evidence while protecting nobody. Runtime, Variant, Architecture, StoreForm
// and Backend come from closed lists this program declares, so they cannot carry
// an identity that was not already ours. SelectedBy holds the NAMES of
// environment variables - "JAVA_HOME", "PATH" - never their values, which is the
// distinction ADR19 draws: the name is the thing that decides, the value is the
// thing that leaks.
func maskTrustStore(r *redact.Redaction, finding *report.Finding) {
	store := *finding.TrustStore
	store.StorePath = r.Text(store.StorePath)
	store.Instance = r.Text(store.Instance)
	store.NotAssessed = r.Text(store.NotAssessed)
	// THE FILE THAT SWITCHED A CHECK OFF IS A PATH LIKE StorePath, a .gitconfig
	// or a pip.ini under somebody's account, so it goes through the same masking
	// - and a copy, for the reason the command below is copied. The setting is a
	// name the program's own documentation gives, never a value.
	if store.VerificationOff != nil {
		off := *store.VerificationOff
		off.File = r.Text(off.File)
		store.VerificationOff = &off
	}
	// THE DETAIL OF A REFUSAL NAMES A CERTIFICATE out of somebody else's chain,
	// and a subject is where a host name lives when it is not in a URL - the
	// reason maskTLSHandshake masks the subjects of the chain.
	store.RefusalDetail = r.Text(store.RefusalDetail)
	// THE COMMAND CARRIES THE PATH, so masking the path and not the command would
	// leave the same directory in the document twice, once masked and once not -
	// and the unmasked copy would be in the line most likely to be pasted into a
	// ticket. It goes through the SAME Redaction, so the store path and the path
	// inside the command come out as one pseudonym rather than two: they are
	// keyed by the real name, not by the field they were found in.
	//
	// A COPY RATHER THAN AN EDIT IN PLACE. The finding is a copy already, but the
	// pointer inside it is not, and masking through it would rewrite the row the
	// core still holds - which would make the masked and unmasked reports the
	// same object.
	if store.Fix != nil {
		fix := *store.Fix
		fix.Command = maskBetween(r, maskAlias(r, fix.Command, fix.AliasFrom), fix.Placeholders)
		store.Fix = &fix
	}
	// TrustFailure is not masked and neither is anything else in a Fix. The
	// failure is a word from a closed list this program declares; the elevation
	// sentence and the caveat name no path, no host and no account - they are
	// about what a store IS, not about where it lives.
	finding.TrustStore = &store
}

// maskAlias builds the keystore alias in a command again from the masked common
// name of the authority it names - ADR166.
//
// THE ALIAS IS THE COMMON NAME IN LOWER CASE AND WITHOUT ITS DOTS, and that is
// what slips past masking the command as it stands. A self-signed server named
// intranet.corp, which --redact hides in the issuer, would come through as
// intranet-corp-3f2a1b9c: the pattern masking a host looks for the dots. So the
// alias is made again from the common name the issuer is masked to, and swapped
// in before the rest of the command is masked.
func maskAlias(r *redact.Redaction, command string, from *report.Anchor) string {
	if from == nil {
		return command
	}
	plain := trust.AliasOf(from.CommonName, from.FingerprintSHA256)
	masked := trust.AliasOf(r.Text(from.CommonName), from.FingerprintSHA256)
	return strings.ReplaceAll(command, plain, masked)
}

// maskBetween masks a command everywhere except its placeholders.
//
// A PLACEHOLDER IS PART OF THE COMMAND'S SHAPE AND NAMES NOBODY - ADR114. The
// contract asks every placeholder to stand in its command, and a name this run
// was told to hide can be spelled like one: a host called certificate.pem turned
// "<certificate.pem>" into a pseudonym, the fix then named a placeholder its
// command no longer held, and the whole report was refused rather than printed.
// So only the text between them is masked, by the same Redaction, and the
// placeholders cross as they are.
func maskBetween(r *redact.Redaction, command string, placeholders []string) string {
	var masked strings.Builder
	for command != "" {
		at, width := len(command), 0
		for _, placeholder := range placeholders {
			// An empty placeholder is found everywhere and would never move this
			// loop on - the contract refuses one, but only after masking.
			if i := strings.Index(command, placeholder); placeholder != "" && i >= 0 && i < at {
				at, width = i, len(placeholder)
			}
		}
		masked.WriteString(r.Text(command[:at]))
		masked.WriteString(command[at : at+width])
		command = command[at+width:]
	}
	return masked.String()
}

// maskTCPConnect is the entry that had to be WRITTEN in order to say that this
// body needs nothing masked.
//
// EVERY FIELD IN IT IS EITHER AN ADDRESS OR A NUMBER. Addresses a name resolved
// to are never masked - they are the answer somebody came for, decided at ADR26
// and narrowed at ADR32, which masks a RESOLVER's address because that one is
// infrastructure rather than an answer. There is no resolver here: this layer
// connects to the target's own addresses.
//
// SO WHY EXIST AT ALL, RATHER THAN LEAVING THE KIND OUT OF THE TABLE. Because a
// missing entry and a deliberate no-op look identical from outside, and only one
// of them is a decision. The guard walking this map against the registry turned
// red the moment the third kind was declared, which is the whole point of it -
// and answering that with silence would waste the guard.
func maskTCPConnect(*redact.Redaction, *report.Finding) {
	// An address stays as it is, so nothing is masked.
}

func maskEnvironmentVariable(r *redact.Redaction, finding *report.Finding) {
	variable := *finding.EnvironmentVariable
	// A variable that is not set has no value and cannot have carried anything,
	// which is a rule the report validator enforces from the other side.
	if variable.Set {
		// The NAME goes in beside the value and is never glued to it - ADR19
		// and D8. Masking the value alone would leave a secret whose name is the
		// only thing saying it is one, and gluing them back together is what
		// deleted the finding in NODE_TLS_REJECT_UNAUTHORIZED=0.
		variable.Value, variable.CarriedCredentials = r.SettingValue(variable.Name, variable.Value)
	}
	finding.EnvironmentVariable = &variable
}

// maskNameResolution puts the resolution body through the same masking as
// everything else on this path.
//
// WHAT IT DOES NOT DO TODAY, WRITTEN HERE RATHER THAN DISCOVERED LATER. Under
// --redact a host name is supposed to become a pseudonym, and Text does that for
// a host sitting INSIDE A URL - which is where every host in this report has
// lived until now. A bare name in a field of its own goes through unchanged
// unless it was handed to redact.New as sensitive, and that list is empty
// (OBS37). So this call is correct and currently has nothing to do to a name
// like example.com. A test pins that, so the day the reach is widened it is a
// decision and not a side effect.
//
// Addresses are deliberately left alone. An address is the diagnosis - the same
// argument that kept trust store paths readable - and a report that masked them
// would answer "what does this resolve to" with "[address-1]".
func maskNameResolution(r *redact.Redaction, finding *report.Finding) {
	answer := *finding.NameResolution
	answer.Name = r.Text(answer.Name)
	answer.Resolver = r.Text(answer.Resolver)
	finding.NameResolution = &answer
}
