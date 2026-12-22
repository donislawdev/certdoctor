package render

import "github.com/donislawdev/certdoctor/internal/core/report"

// jsonProxyStack is the seventh body: one PLACE this machine keeps proxy
// settings in, and what it says about this target.
type jsonProxyStack struct {
	Stack string `json:"stack"`
	Read  bool   `json:"read"`
	// Null when there is nothing to add. A place that would not answer must
	// carry one, which the core refuses to let through otherwise.
	Detail *string `json:"detail"`
	// Null means this place was not read; an empty array means it was read and
	// names no proxy. Those two are the pair this whole layer exists to keep
	// apart, so the difference is in the document rather than left to charity.
	Servers []jsonProxyServer `json:"servers"`
	// Which entry applies to this target, or null when none does.
	Selected *jsonProxyServer `json:"selected"`
	// The list as the place holds it. Withheld under --redact rather than
	// masked - its entries are wildcards and abbreviated networks, and a rule
	// that recognised them as machines does not exist.
	Bypass    string `json:"bypass"`
	BypassSet bool   `json:"bypass_set"`
	// Null when there is no list to read.
	BypassRules []jsonProxyBypassRule `json:"bypass_rules"`
	// Empty when this place names no automatic configuration script. Naming one
	// is a fact of configuration and never proof that anything uses it.
	PACURL string `json:"pac_url"`
	// NULL IS A THIRD ANSWER: this place does not have that setting at all.
	AutoDetect *bool `json:"auto_detect"`
	// Never null. Our sentences about what this row does not settle.
	Caveats []string `json:"caveats"`
}

// jsonPACScript is the ninth body: ONE automatic configuration script this run
// resolved, and what it says about this target.
//
// THE UNIT IS THE SCRIPT RATHER THAN THE PLACE THAT NAMED IT. Two Windows
// stacks routinely hold one AutoConfigURL, so a row per place would fetch it
// twice and print two answers a file using Math.random is entitled to make
// differ - and a script the user named on the command line would have no row at
// all, because nobody keeps proxy configuration there.
type jsonPACScript struct {
	URL string `json:"url"`
	// Never empty: a stack name, or the token for the command line. Several
	// namers of one script are one row with both names, never two rows.
	NamedBy []string `json:"named_by"`
	Fetched bool     `json:"fetched"`
	// Null when there is nothing to add. A script that was not fetched must
	// carry one, which the core refuses to let through otherwise.
	Detail *string `json:"detail"`
	// Empty when nothing was evaluated. The closed list of outcomes lives in
	// internal/core/pac beside the evaluator that produces them.
	Outcome string `json:"outcome"`
	// The answer verbatim, so a consumer can quote the file rather than our
	// reading of it. WITHHELD under --redact rather than masked: it is somebody
	// else's sentence holding a bare host:port, which no masking rule
	// recognises as a machine.
	Answer string `json:"answer"`
	// Null when nothing was evaluated; empty for every outcome but an answer.
	Directives []jsonPACDirective `json:"directives"`
	// The first entry a client would follow, or null when the answer named none
	// this program recognises.
	Selected *jsonPACDirective `json:"selected"`
	// Every distinct host this script sent to a resolver while it decided, in
	// the order it first asked about each. Null when the script never ran, empty
	// when it ran and asked about nothing. MASKED under --redact rather than
	// withheld: these are bare host names, so the pseudonym map handles them and
	// a reader keeps the count and any repetition.
	Asked []string `json:"asked"`
	// Never null. Our sentences about what this row does not settle.
	Caveats []string `json:"caveats"`
}

// jsonProxyChallenge is the tenth body: ONE proxy endpoint this run asked
// whether it wants credentials, or declined to ask.
//
// THE UNIT IS THE ENDPOINT RATHER THAN THE PLACE THAT NAMED IT, the same
// argument jsonPACScript makes about scripts, one level along: two Windows
// stacks and a script routinely arrive at one host:port, and a row per namer
// would open that connection three times and print three answers a proxy under
// load is entitled to make differ.
//
// NO CREDENTIALS ARE IN HERE AND THERE IS NOWHERE TO PUT ANY. Inviolable rule
// 17 says they never reach this document whatever --redact says, and the
// question this row records is what happens to a machine that offers none.
type jsonProxyChallenge struct {
	// The address as it was dialled, which is the address that went into the
	// allowed set. Masked under --redact through the same pseudonym map as every
	// other address in this document.
	Endpoint string `json:"endpoint"`
	// Never empty: stack names, and the token for an automatic configuration
	// script. Several namers of one endpoint are one row with all their names.
	NamedBy []string `json:"named_by"`
	Asked   bool     `json:"asked"`
	// Null when there is nothing to add. An endpoint that was not asked must
	// carry one, which the core refuses to let through otherwise.
	Detail *string `json:"detail"`
	// Empty when nothing was asked. WHICH QUESTION WAS PUT DECIDES WHAT THE
	// ANSWER MEANS - probe S15 measured a CONNECT to a non-SSL port being
	// refused by a proxy that wants no credentials at all, so a consumer that
	// cannot see the shape cannot tell that refusal from a real one.
	Query string `json:"query"`
	// Zero when nothing was asked. THE CODE AND NOT THE PROXY'S SENTENCE -
	// inviolable rule 19.
	Status int `json:"status"`
	// Empty when the proxy offered none.
	Schemes []jsonProxyAuthScheme `json:"schemes"`
	// That the configuration naming this endpoint held a credential, which was
	// cut off where it was read and NOT sent here. It is what stops this row
	// accusing a machine that has one.
	CarriedCredentials bool `json:"carried_credentials"`
	// Never null. Our sentences about what this row does not settle.
	Caveats []string `json:"caveats"`
}

// jsonProxyAuthScheme is one way a proxy offered to be told who is asking.
//
// THE TWO FIELDS ARE TREATED DIFFERENTLY UNDER --redact AND THAT IS WHY THEY
// ARE TWO. A scheme name is a token from the IANA registry, so it is an
// identifier and is printed; a realm is free text an administrator typed into
// somebody else's proxy, so it is WITHHELD rather than masked - the third field
// in this document so treated, after bypass and answer, and for the same reason.
type jsonProxyAuthScheme struct {
	Scheme string `json:"scheme"`
	Realm  string `json:"realm"`
}

type jsonPACDirective struct {
	// The keyword as the file spelled it, upper cased.
	Kind string `json:"kind"`
	// Empty for DIRECT, which names no endpoint.
	Endpoint string `json:"endpoint"`
	// An unrecognised keyword is carried rather than dropped - inviolable rule
	// 15. Dropping one would let this document say a client goes direct when
	// the file named something certdoctor failed to read.
	Recognised bool `json:"recognised"`
}

type jsonProxyServer struct {
	// Empty when the entry is the default for every protocol without one of its
	// own, which is a state rather than a gap.
	Protocol string `json:"protocol"`
	// Empty when the entry did not say. Not the same question as Protocol.
	Scheme  string `json:"scheme"`
	Address string `json:"address"`
	// Never the credential - only that one was there and was dropped.
	CarriedCredentials bool `json:"carried_credentials"`
}

type jsonProxyBypassRule struct {
	Rule     string `json:"rule"`
	Bypasses bool   `json:"bypasses"`
}

// jsonStackDivergence is the eighth body, and at most one row per run carries
// it.
//
// THE KEY CARRIES ITS SUBJECT. Two closed lists in this program both hold
// one_sided and both do so rightly, so the one about places is named for places
// - name_resolution above already holds the one about addresses.
type jsonStackDivergence struct {
	Class string `json:"class"`
	// Never fewer than two: a class is a sentence about a comparison.
	Stacks []string `json:"stacks"`
}

// proxyStackOf encodes the proxy configuration body.
//
// NIL AND EMPTY ARE CARRIED ACROSS RATHER THAN NORMALISED, for the servers and
// for the exception list readings alike. A place that was not read names nothing
// and a place that was read may name nothing, and a conversion producing an
// empty array for both would erase the one distinction this layer is for.
//
// CAVEATS ARE NEVER NULL. An empty array says there is nothing to add, which is
// an answer; a null would read as "nobody considered it".
func proxyStackOf(finding report.Finding) *jsonProxyStack {
	if finding.ProxyStack == nil {
		return nil
	}
	stack := *finding.ProxyStack
	return &jsonProxyStack{
		Stack:       stack.Stack,
		Read:        stack.Read,
		Detail:      optional(stack.Detail),
		Servers:     proxyServersOf(stack.Servers),
		Selected:    proxyServerOrNil(stack.Selected),
		Bypass:      stack.Bypass,
		BypassSet:   stack.BypassSet,
		BypassRules: proxyBypassRulesOf(stack.BypassRules),
		PACURL:      stack.PACURL,
		AutoDetect:  tristate(stack.AutoDetect),
		// COPIED AND NEVER ALIASED, and never null: an empty array says there is
		// nothing to add, which is an answer, while a null would read as nobody
		// having considered it.
		Caveats: append([]string{}, stack.Caveats...),
	}
}

// pacScriptOf carries a script row across.
//
// NIL STAYS NIL FOR THE DIRECTIVES, and here the pair is "nothing was
// evaluated" against "it was evaluated and named no entry" - ADR20 one row
// further along than the servers below. CAVEATS ARE NEVER NULL, for the reason
// proxyStackOf gives.
func pacScriptOf(finding report.Finding) *jsonPACScript {
	if finding.PACScript == nil {
		return nil
	}
	script := *finding.PACScript
	return &jsonPACScript{
		URL:        script.URL,
		NamedBy:    append([]string{}, script.NamedBy...),
		Fetched:    script.Fetched,
		Detail:     optional(script.Detail),
		Outcome:    script.Outcome,
		Answer:     script.Answer,
		Directives: pacDirectivesOf(script.Directives),
		Selected:   pacDirectiveOrNil(script.Selected),
		Asked:      askedNamesOf(script.Asked),
		Caveats:    append([]string{}, script.Caveats...),
	}
}

// askedNamesOf carries the resolver questions across, KEEPING NULL APART FROM
// EMPTY - ADR20. A script that never ran asked nothing because nobody looked; a
// script that ran and asked nothing is a measurement, and an array is how this
// document says one was taken.
func askedNamesOf(names []string) []string {
	if names == nil {
		return nil
	}
	return append([]string{}, names...)
}

// proxyChallengeOf carries a challenge row across.
//
// CAVEATS AND SCHEMES ARE NEVER NULL, for the reason proxyStackOf gives about
// caveats: an empty array says "there is nothing to add", which is an answer,
// and a null would say the question was never asked.
func proxyChallengeOf(finding report.Finding) *jsonProxyChallenge {
	if finding.ProxyChallenge == nil {
		return nil
	}
	challenge := *finding.ProxyChallenge
	return &jsonProxyChallenge{
		Endpoint:           challenge.Endpoint,
		NamedBy:            append([]string{}, challenge.NamedBy...),
		Asked:              challenge.Asked,
		Detail:             optional(challenge.Detail),
		Query:              challenge.Query,
		Status:             challenge.Status,
		Schemes:            proxyAuthSchemesOf(challenge.Schemes),
		CarriedCredentials: challenge.CarriedCredentials,
		Caveats:            append([]string{}, challenge.Caveats...),
	}
}

func proxyAuthSchemesOf(schemes []report.ProxyAuthScheme) []jsonProxyAuthScheme {
	out := make([]jsonProxyAuthScheme, 0, len(schemes))
	for _, scheme := range schemes {
		out = append(out, jsonProxyAuthScheme{Scheme: scheme.Scheme, Realm: scheme.Realm})
	}
	return out
}

func pacDirectivesOf(directives []report.PACDirective) []jsonPACDirective {
	if directives == nil {
		return nil
	}
	out := make([]jsonPACDirective, 0, len(directives))
	for _, directive := range directives {
		out = append(out, pacDirectiveOf(directive))
	}
	return out
}

// pacDirectiveOrNil takes the pointer through a local, for the reason
// proxyServerOrNil gives: a pointer into a value that lives elsewhere is a
// pointer this document does not own.
func pacDirectiveOrNil(directive *report.PACDirective) *jsonPACDirective {
	if directive == nil {
		return nil
	}
	converted := pacDirectiveOf(*directive)
	return &converted
}

func pacDirectiveOf(directive report.PACDirective) jsonPACDirective {
	return jsonPACDirective{
		Kind:       directive.Kind,
		Endpoint:   directive.Endpoint,
		Recognised: directive.Recognised,
	}
}

func proxyServersOf(servers []report.ProxyServer) []jsonProxyServer {
	if servers == nil {
		return nil
	}
	out := make([]jsonProxyServer, 0, len(servers))
	for _, server := range servers {
		out = append(out, proxyServerOf(server))
	}
	return out
}

// proxyServerOrNil takes the pointer through a local, for the reason the
// handshake body gives: a pointer into a value that lives elsewhere is a pointer
// this document does not own.
func proxyServerOrNil(server *report.ProxyServer) *jsonProxyServer {
	if server == nil {
		return nil
	}
	encoded := proxyServerOf(*server)
	return &encoded
}

func proxyServerOf(server report.ProxyServer) jsonProxyServer {
	return jsonProxyServer{
		Protocol:           server.Protocol,
		Scheme:             server.Scheme,
		Address:            server.Address,
		CarriedCredentials: server.CarriedCredentials,
	}
}

func proxyBypassRulesOf(rules []report.ProxyBypassRule) []jsonProxyBypassRule {
	if rules == nil {
		return nil
	}
	out := make([]jsonProxyBypassRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, jsonProxyBypassRule{Rule: rule.Rule, Bypasses: rule.Bypasses})
	}
	return out
}

// stackDivergenceOf encodes the comparison body.
func stackDivergenceOf(finding report.Finding) *jsonStackDivergence {
	if finding.StackDivergence == nil {
		return nil
	}
	compared := *finding.StackDivergence
	return &jsonStackDivergence{Class: compared.Class, Stacks: append([]string{}, compared.Stacks...)}
}
