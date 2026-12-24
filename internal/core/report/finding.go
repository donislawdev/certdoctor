package report

import "fmt"

// FindingKind says what sort of fact a finding carries.
//
// The list is closed and has a registry, for the same reason NoteKind does: a
// consumer has to be able to branch on it without reading English. It is also
// the discriminator of a union - the body of a finding is typed per kind, and
// the kind is what says which body to expect.
type FindingKind string

const (
	// FindingEnvironmentVariable - one environment variable that decides trust
	// or proxying, exactly as it was found.
	FindingEnvironmentVariable FindingKind = "environment_variable"
	// FindingNameResolution - one answer to "what does this name resolve to",
	// seen through one of the two lenses L1 looks through.
	FindingNameResolution FindingKind = "name_resolution"
	// FindingTCPConnect - one attempt to open a TCP connection to one address.
	FindingTCPConnect FindingKind = "tcp_connect"

	// FindingTLSHandshake - what one server presented when the connection was
	// upgraded to TLS. THE KIND THIS WHOLE DISCRIMINATED UNION WAS BUILT FOR:
	// docs/18 named L4 by name back in P2, when there was exactly one kind and
	// the machinery looked oversized, because a certificate chain is the case a
	// flat {kind, name, value} envelope cannot carry.
	FindingTLSHandshake FindingKind = "tls_handshake"

	// FindingTrustStore - ONE trust store belonging to ONE instance of one
	// runtime, and what it makes of the chain L4 saw. The unit is the STORE, not
	// the runtime, because a machine holds many - measured 2026-08-18: six Java
	// stores and two curl binaries on this one, ADR48. A kind per runtime would
	// have made "does java trust this" a single answer, which is the claim this
	// product exists to disprove.
	FindingTrustStore FindingKind = "trust_store"

	// FindingSigningAuthority - WHO signed the leaf, and how widely the stores
	// on this machine hold that signer. One per run rather than one per store,
	// because the question is about the machine as a whole.
	//
	// IT IS NAMED FOR WHAT IT MEASURES RATHER THAN FOR WHAT IT MIGHT MEAN, and
	// that is ADR53 rather than timidity. Measured 2026-08-19 on the bench: an
	// intercepting middlebox and an honest internal server under a company's own
	// certificate authority produce the SAME answer in every field this program
	// has - same holding, same refusal, same repair, and once the middlebox is
	// given an intermediate, the same complete chain. A kind called
	// "interception" would therefore be an accusation printed on the ordinary
	// case, which inviolable rule 21 calls harm rather than a defect.
	FindingSigningAuthority FindingKind = "signing_authority"

	// FindingProxyStack - what ONE place a machine keeps proxy configuration in
	// says about proxying this target. The unit is the STACK and not the
	// program, for the reason the glossary gives about proxy.Stack: several
	// programs read one stack and one program reads two, so a report organised
	// by program would repeat itself and still miss the case this layer exists
	// for.
	FindingProxyStack FindingKind = "proxy_stack"

	// FindingStackDivergence - how the stacks on this machine differ from each
	// other. Exactly one per run, and only when there were two stacks to
	// compare.
	//
	// IT IS A KIND OF ITS OWN RATHER THAN A FIELD ON THE ROW ABOVE, and the
	// reason is ADR65 made structural. A class is a sentence about a COMPARISON,
	// so it belongs to no single stack - L1 could hang its class on the system
	// view because two views make an obvious second party, and a set of stacks
	// has no such party. Hanging it on one row would mean picking one, and the
	// class would then disappear with that row. As a kind, its ABSENCE says
	// "fewer than two stacks could be read", which is exactly the condition
	// ADR65 wrote down.
	//
	// THE NAME CARRIES ITS SUBJECT ON PURPOSE. proxy.Divergence and
	// report.Divergence are two closed lists that both hold one_sided, both
	// rightly, because the shape of the question is the same and the subject is
	// not. A key called "divergence" would drop two vocabularies into one field
	// name.
	FindingStackDivergence FindingKind = "stack_divergence"

	// FindingPACScript - one automatic configuration script this run resolved,
	// and what it says about this target.
	//
	// THE UNIT IS THE SCRIPT AND NOT THE PLACE THAT NAMED IT, which is the same
	// argument the row above makes one level along. Two stacks on one Windows
	// machine routinely name the SAME AutoConfigURL, and a row per place would
	// fetch it twice, run it twice and print two answers that a file calling
	// Math.random is entitled to make differ. It is also the only shape in which
	// a script the USER named on the command line has anywhere to go: nobody
	// keeps proxy configuration there, so there is no stack to hang it on.
	//
	// AND THE ANSWER DEPENDS ON THE TARGET RATHER THAN ON THE PLACE. A PAC file
	// is asked about one URL and answers about that URL; where its address was
	// read from changes nothing about what it says. Fields whose value does not
	// vary with a row's subject do not belong on that row.
	FindingPACScript FindingKind = "pac_script"

	// FindingProxyChallenge - what ONE proxy endpoint answered when this run
	// asked it whether it wants credentials, or why it was not asked.
	//
	// THE UNIT IS THE ENDPOINT AND NOT THE PLACE THAT NAMED IT, for the third
	// time in this arc and for the reason the two rows above give. Two Windows
	// stacks and a script routinely arrive at the SAME "host:port", and a row
	// per namer would open the same connection three times and print three
	// answers a proxy under load is entitled to make differ.
	//
	// A ROW EXISTS EVEN WHEN NOTHING WAS ASKED, which is inviolable rule 1 and
	// not thoroughness. An endpoint this run declined to ask - a SOCKS proxy, an
	// address with no port, one every reading of the exception list sends this
	// target past - is a place a reader may still be wondering about, and a
	// silent omission reads as "certdoctor checked and found nothing wrong".
	FindingProxyChallenge FindingKind = "proxy_challenge"

	// FindingProgramRoute - which way one program goes to this target, and what
	// decides it - ADR191.
	//
	// THE UNIT IS THE PROGRAM, and it is the first row of this layer that is not
	// about a place or an endpoint. A place says what is written there, and two
	// programs on one machine read different places.
	FindingProgramRoute FindingKind = "program_route"
)

// findingKindMeanings is the registry. The registry test refuses a kind that is
// declared without one.
var findingKindMeanings = map[FindingKind]string{
	FindingEnvironmentVariable: "an environment variable that decides trust or proxying",
	FindingNameResolution:      "one answer to what a name resolves to, through one named lens",
	FindingTCPConnect:          "one attempt to open a TCP connection to one address",
	FindingTLSHandshake:        "what one server presented when the connection to one address was upgraded to TLS",
	FindingTrustStore:          "one trust store of one runtime instance, and what it makes of the presented chain",
	FindingSigningAuthority:    "who signed the leaf, and how widely the trust stores on this machine hold that signer",
	FindingProxyStack:          "one place this machine keeps proxy configuration, and what it says about this target",
	FindingStackDivergence:     "how the proxy configuration stacks on this machine differ from one another",
	FindingPACScript:           "one automatic configuration script this run resolved, and what it says about this target",
	FindingProxyChallenge:      "one proxy endpoint this run asked whether it wants credentials, or why it was not asked",
	FindingProgramRoute:        "whether one program goes to this target through a proxy, and what decides it",
}

// AllFindingKinds lists every kind exactly once, in declaration order.
//
// THE MACHINERY WAS BUILT FOR A SECOND KIND AND THE SECOND KIND HAS ARRIVED. A
// flat shape of name and value carried the first one and would have broken on
// this one: a resolution answer is a view, a resolver, a record type, a response
// code, a list of addresses and a duration. Squeezing that into a pair gives
// either one row per field with the relationship glued into the key, or an
// untyped blob - and then the schema stops saying anything.
//
// WHAT IS WORTH KNOWING IS WHERE IT CAME FROM. The justification written when
// this had one member named a CERTIFICATE IN L4 as the case that would break the
// simpler shape - named and dated rather than imagined, which was the point. It
// was the right argument about the wrong layer: L1 broke it first, three
// milestones earlier. The lesson is not to argue harder about which case it will
// be, but that a shape chosen for a named future case earns its keep even when
// the case that arrives is a different one.
var AllFindingKinds = []FindingKind{
	FindingEnvironmentVariable,
	FindingNameResolution,
	FindingTCPConnect,
	FindingTLSHandshake,
	FindingTrustStore,
	FindingSigningAuthority,
	FindingProxyStack,
	FindingStackDivergence,
	FindingPACScript,
	FindingProxyChallenge,
	FindingProgramRoute,
}

// Valid reports whether k is one of the declared kinds.
func (k FindingKind) Valid() bool {
	_, ok := findingKindMeanings[k]
	return ok
}

// Meaning returns the English text for k, or the empty string outside the
// registry.
func (k FindingKind) Meaning() string { return findingKindMeanings[k] }

// String makes FindingKind printable without a conversion at every call site.
func (k FindingKind) String() string { return string(k) }

// Source says how we know a finding.
//
// THIS IS RULE 18 WRITTEN INTO THE DATA. Every claim this program makes about
// somebody else's machine has to carry where it came from, and a field is the
// only form of that which survives being pasted into a ticket. "Measured" and
// "read out of a configuration file" are different strengths of claim, and a
// report that shows them identically is inviting the reader to trust the weaker
// one as much as the stronger.
type Source string

const (
	// SourceDetected - observed directly on this machine.
	SourceDetected Source = "detected"
	// SourceConfigured - read from configuration somebody wrote.
	SourceConfigured Source = "configured"
	// SourceDerived - worked out from something else rather than observed. In a
	// container the host's view of DNS can only be derived.
	SourceDerived Source = "derived"
	// SourceDefault - nothing set it, this is what applies in that case.
	SourceDefault Source = "default"
)

var sourceMeanings = map[Source]string{
	SourceDetected:   "observed directly on this machine",
	SourceConfigured: "read from configuration somebody wrote",
	SourceDerived:    "worked out from something else rather than observed",
	SourceDefault:    "nothing set it, so this is what applies",
}

// AllSources lists every source exactly once, in declaration order.
var AllSources = []Source{SourceDetected, SourceConfigured, SourceDerived, SourceDefault}

// Valid reports whether s is one of the declared sources.
func (s Source) Valid() bool {
	_, ok := sourceMeanings[s]
	return ok
}

// Meaning returns the English text for s, or the empty string outside the
// registry.
func (s Source) Meaning() string { return sourceMeanings[s] }

// String makes Source printable without a conversion at every call site.
func (s Source) String() string { return string(s) }

// Finding is one fact a layer established about this machine.
//
// THE SHAPE IS AN ENVELOPE PLUS A TYPED BODY. Kind, Summary and Source are
// common to every finding and are what a renderer can show WITHOUT KNOWING THE
// KIND - that is what keeps the three output surfaces at parity by default
// rather than by discipline. The body is one field per kind, and exactly one of
// them is set.
//
// Summary is always present and is not decoration. It is the sentence a terminal
// or a markdown report prints when it has no special handling for this kind, so
// a finding added later renders somewhere useful on every surface from the day
// it exists.
type Finding struct {
	Kind    FindingKind
	Summary string
	Source  Source

	// EnvironmentVariable is set when Kind is FindingEnvironmentVariable.
	EnvironmentVariable *EnvironmentVariable
	// NameResolution is set when Kind is FindingNameResolution.
	NameResolution *NameResolution
	// TCPConnect is set when Kind is FindingTCPConnect.
	TCPConnect *TCPConnect
	// TLSHandshake is set when Kind is FindingTLSHandshake.
	TLSHandshake *TLSHandshake
	// TrustStore is set when Kind is FindingTrustStore.
	TrustStore *TrustStore
	// SigningAuthority is set when Kind is FindingSigningAuthority.
	SigningAuthority *SigningAuthority
	// ProxyStack is set when Kind is FindingProxyStack.
	ProxyStack *ProxyStack
	// StackDivergence is set when Kind is FindingStackDivergence.
	StackDivergence *StackDivergence
	// PACScript is set when Kind is FindingPACScript.
	PACScript *PACScript
	// ProxyChallenge is set when Kind is FindingProxyChallenge.
	ProxyChallenge *ProxyChallenge
	// ProgramRoute is set when Kind is FindingProgramRoute.
	ProgramRoute *ProgramRoute
}

// EnvironmentVariable is the body of an environment variable finding.
type EnvironmentVariable struct {
	// Name is the spelling exactly as it was looked up, never normalised.
	//
	// HTTP_PROXY AND http_proxy ARE NOT TWO SPELLINGS OF ONE THING. curl
	// honours the http one ONLY in lower case, deliberately, so that a Proxy
	// header arriving in a CGI request cannot become a variable. On Linux the
	// two are separate variables and the upper case one is ignored for http. On
	// Windows the environment is case-insensitive, so they are one variable and
	// it is honoured. The same configuration therefore behaves differently on
	// the two systems, which is exactly the class of divergence this tool
	// exists to report - and a row that merged the spellings would be true and
	// misleading at once.
	Name string
	// Value is what the variable holds, after masking. Empty string and unset
	// are different facts and Set is what tells them apart.
	Value string
	// Set distinguishes a variable that is absent from one set to nothing.
	// HTTPS_PROXY= with no value turns proxying off in some tools, so the two
	// are not the same answer.
	Set bool
	// CarriedCredentials records that masking removed something. The fact that a
	// proxy URL carries credentials is half the answer to "why do I get a 407",
	// and it is the half that can be said without saying the secret.
	//
	// IT IS FILLED IN ON THE ASSEMBLY PATH, NOT BY THE LAYER. Answering it means
	// asking the masking rules whether they would remove anything, and a layer is
	// not allowed to reach the masking package - ADR18. The layer hands back the
	// raw value and the orchestrator answers this alongside masking it, from the
	// same text, so the two can never disagree.
	CarriedCredentials bool
}

var findingBodies = map[FindingKind]func(Finding) bool{
	FindingEnvironmentVariable: func(f Finding) bool { return f.EnvironmentVariable != nil },
	FindingNameResolution:      func(f Finding) bool { return f.NameResolution != nil },
	FindingTCPConnect:          func(f Finding) bool { return f.TCPConnect != nil },
	FindingTLSHandshake:        func(f Finding) bool { return f.TLSHandshake != nil },
	FindingTrustStore:          func(f Finding) bool { return f.TrustStore != nil },
	FindingSigningAuthority:    func(f Finding) bool { return f.SigningAuthority != nil },
	FindingProxyStack:          func(f Finding) bool { return f.ProxyStack != nil },
	FindingStackDivergence:     func(f Finding) bool { return f.StackDivergence != nil },
	FindingPACScript:           func(f Finding) bool { return f.PACScript != nil },
	FindingProxyChallenge:      func(f Finding) bool { return f.ProxyChallenge != nil },
	FindingProgramRoute:        func(f Finding) bool { return f.ProgramRoute != nil },
}

// Breach names what is wrong with a finding, or returns the empty string for one
// that is well formed. The wording continues a sentence naming the finding, so
// it says what the finding does rather than what was checked.
//
// IT IS USED IN TWO PLACES AND BOTH ARE NEEDED. The orchestrator asks it of an
// answer a layer just handed over, and degrades that layer alone if it is wrong.
// The report validator asks it again of the assembled report, before anything is
// printed. The first keeps one layer's mistake from taking the run down, the
// second is what stands there if a finding ever reaches a report by some other
// route.
func (f Finding) Breach() string {
	switch {
	case !f.Kind.Valid():
		return fmt.Sprintf("carries the kind %q, which is outside the registry", f.Kind)
	case f.Summary == "":
		return "carries no summary, and the summary is the one line a surface can render without knowing the kind"
	case !f.Source.Valid():
		return fmt.Sprintf("carries the source %q, so it does not say how strongly it is known", f.Source)
	}

	// Walked in declaration order rather than over the map, so that a finding
	// with two defects is always described the same way.
	for _, kind := range AllFindingKinds {
		present, declared := findingBodies[kind]
		if !declared {
			return fmt.Sprintf("is of a kind %q whose body nothing knows how to find", kind)
		}
		switch {
		case kind == f.Kind && !present(f):
			return fmt.Sprintf("says it is %s and carries no body of that kind", kind)
		case kind != f.Kind && present(f):
			return fmt.Sprintf("says it is %s and carries a %s body as well", f.Kind, kind)
		}
	}
	return f.bodyBreach()
}

// bodyBreach asks the body itself, once the envelope is known to be sound.
//
// The resolution body is handed the envelope's Source as well, and it is the
// first rule in this file that spans the two. The reason is ADR23: how strongly
// an answer is known lives in the envelope, WHICH LENS it came through lives in
// the body, and one combination of the two is a claim nobody could have made.
func (f Finding) bodyBreach() string {
	switch {
	case f.EnvironmentVariable != nil:
		return f.EnvironmentVariable.breach()
	case f.NameResolution != nil:
		return f.NameResolution.breach(f.Source)
	case f.TCPConnect != nil:
		return f.TCPConnect.breach()
	case f.TLSHandshake != nil:
		return f.TLSHandshake.breach()
	case f.TrustStore != nil:
		return f.TrustStore.breach()
	case f.SigningAuthority != nil:
		// THE SUMMARY IS HANDED IN, and this is the second rule in this file
		// that spans the envelope and the body - the first being the resolution
		// body above, for the reason ADR23 gives. Here the reason is inviolable
		// rule 21: the sentence a reader acts on lives in the envelope, and the
		// one fact that makes an accusation safe to print lives in the body.
		// Checking either alone would check nothing.
		return f.SigningAuthority.breach(f.Summary)
	case f.ProxyStack != nil:
		return f.ProxyStack.breach()
	case f.StackDivergence != nil:
		return f.StackDivergence.breach()
	case f.PACScript != nil:
		return f.PACScript.breach()
	case f.ProxyChallenge != nil:
		return f.ProxyChallenge.breach()
	case f.ProgramRoute != nil:
		return f.ProgramRoute.breach()
	}
	return ""
}

// breach refuses the two states that would say something nobody measured.
//
// A variable that is not set cannot carry a value and cannot have had anything
// masked out of it. Either combination renders as an ordinary row and reads as a
// fact, which is the quiet failure this whole type exists to prevent.
func (e EnvironmentVariable) breach() string {
	switch {
	case e.Name == "":
		return "carries an environment variable with no name, which would render as a row with nothing in front of it"
	case !e.Set && e.Value != "":
		return fmt.Sprintf("says %s is not set and carries a value for it anyway", e.Name)
	case !e.Set && e.CarriedCredentials:
		return fmt.Sprintf("says %s is not set and that masking took something out of it", e.Name)
	}
	return ""
}
