package render

import (
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// findingValue is the part of a finding that only means anything once the kind
// is known. It is the empty string for a kind this renderer has no handling for,
// which is how a kind added later still reaches this page through its summary
// instead of vanishing from it.
//
// A CONTRACT FOR WHOEVER PRODUCES A FINDING, because this is where it bites: a
// variable that is SET TO NOTHING has no value to print, so its summary is the
// only thing that can say so. The difference between unset and set to nothing
// decides whether some tools proxy at all, and it must not survive only in the
// machine readable document.
func findingValue(finding report.Finding) string {
	switch {
	case finding.EnvironmentVariable != nil:
		variable := finding.EnvironmentVariable
		if !variable.Set {
			return ""
		}
		return variable.Value
	case finding.NameResolution != nil:
		return resolutionValue(*finding.NameResolution)
	case finding.TCPConnect != nil:
		return connectValue(*finding.TCPConnect)
	case finding.TLSHandshake != nil:
		return handshakeValue(*finding.TLSHandshake)
	case finding.ProxyStack != nil:
		return proxyStackValue(*finding.ProxyStack)
	case finding.PACScript != nil:
		return pacScriptValue(*finding.PACScript)
	case finding.ProxyChallenge != nil:
		return proxyChallengeValue(*finding.ProxyChallenge)
	case finding.ProgramRoute != nil:
		return programRouteValue(*finding.ProgramRoute)
	}
	return ""
}

// proxyChallengeValue is what a person needs from a challenge row beyond its
// summary: which proxy answered, and how it offered to be told who is asking.
//
// THE ENDPOINT IS HERE AND NOT IN THE SUMMARY, the masking rule the core states
// at summaryOfChallenge: a summary is masked by a rule that cannot recognise a
// bare "host:port" as a machine, and this body is masked by one that can.
//
// THE REALM IS NOT PRINTED. It is in the machine readable document, where it is
// withheld under --redact; on this page it would be a line of somebody else's
// prose, free to be a company name and free to be in a language this page is
// not. The scheme is the part that says what to do next, and it is a registered
// token rather than free text.
//
// THE STATUS CODE IS NOT PRINTED EITHER WHEN IT IS THE ONE THAT MATTERS. A 407
// already has a sentence of its own in the summary, and repeating the number
// beside it would say one thing twice; every other code has no sentence, so
// there the number IS the answer and the summary carries it.
func proxyChallengeValue(challenge report.ProxyChallenge) string {
	if !challenge.Asked {
		return challenge.Endpoint
	}
	parts := []string{challenge.Endpoint}
	for _, scheme := range challenge.Schemes {
		parts = append(parts, scheme.Scheme)
	}
	return strings.Join(parts, ", ")
}

// pacScriptValue is what a person needs from a script row beyond its summary:
// where the script sends THIS URL.
//
// THE ENDPOINT IS HERE AND NOT IN THE SUMMARY, for the reason proxyStackValue
// gives one function down: a summary is masked by a rule that cannot recognise
// a bare "host:port" as a machine, and this body is masked by one that can, so
// printing it from here prints the MASKED value.
//
// THE VERBATIM ANSWER IS NOT PRINTED. It is in the machine readable document,
// where a reader who wants the file's own words can find them; on this page it
// would be a second spelling of the line below, free to disagree with it under
// --redact, where one is withheld and the other pseudonymised.
//
// A SCRIPT NOBODY COULD FETCH PRINTS NOTHING HERE and says so in its summary,
// which is the line every surface renders without knowing the kind.
func pacScriptValue(script report.PACScript) string {
	if script.Selected == nil {
		return ""
	}
	if script.Selected.Endpoint == "" {
		return script.Selected.Kind
	}
	return script.Selected.Kind + " " + script.Selected.Endpoint
}

// proxyStackValue is what a person needs from a proxy row beyond its summary:
// whether this target skips the proxy, and under whose reading.
//
// THE ADDRESS IS HERE AND NOT IN THE SUMMARY, and that is the masking rule the
// core states at summaryOf rather than a layout choice: a summary is masked by a
// rule that cannot recognise a bare "host:port" as a machine, and this body is
// masked by one that can. Printing it from here prints the MASKED value.
//
// THE READINGS ARE HERE TOO, because they are the fact somebody opened this tool
// to find: ONE exception list gives DIFFERENT answers to different programs on
// one machine, and no single line of prose can carry that.
//
// THE EXCEPTION LIST ITSELF IS NOT PRINTED. It is in the machine readable
// document, where a reader who wants the entries can find them; on this page it
// would be a column of somebody's internal host names, wide enough to push the
// answer off the line.
//
// A CLASS OF DIVERGENCE IS NOT HERE EITHER, and that is not an omission: it is
// a row of its own with a summary of its own, so printing it again beside every
// stack would say one thing several times and let the copies disagree.
func proxyStackValue(stack report.ProxyStack) string {
	var parts []string
	if stack.Selected != nil {
		parts = append(parts, stack.Selected.Address)
	}
	for _, rule := range stack.BypassRules {
		parts = append(parts, fmt.Sprintf("%s: %s", rule.Rule, bypassWord(rule.Bypasses)))
	}
	return strings.Join(parts, ", ")
}

// bypassWord says which way the answer went, in words rather than as a boolean.
//
// "true" IN A COLUMN OF A REPORT IS AMBIGUOUS about which question it answers,
// and this one is easy to read backwards: a list of exceptions matching means
// the proxy is NOT used.
func bypassWord(bypasses bool) string {
	if bypasses {
		return "direct"
	}
	return "via proxy"
}

// handshakeValue is what was negotiated, for a row where anything was - also
// one that did not complete because the server refused us for want of a client
// certificate, ADR161. A row where nothing was negotiated has none of the three
// and shows nothing.
//
// THE REASON A HANDSHAKE FAILED IS DELIBERATELY NOT HERE, for the same reason
// the outcome is missing from connectValue one function up: it belongs in the
// summary, the line every surface renders without knowing the kind. A row that
// showed why it failed only in a column this renderer happens to print would go
// silent the day a markdown renderer exists.
//
// THE CIPHER IS SHOWN BY NAME AND THAT IS NOT A CONTRADICTION OF RULE 19. This
// is the surface a person reads; the number is in the document a program reads,
// beside the name, and the contract says which of the two to branch on.
func handshakeValue(shake report.TLSHandshake) string {
	// Assembled by skipping what is absent rather than by joining and trimming.
	// A protocol nobody agreed on is a real state, and an empty entry in this
	// list would render as a stray comma that reads like a missing value.
	said := make([]string, 0, 3)
	for _, part := range []string{shake.Version, shake.CipherSuiteName, shake.ALPN} {
		if part != "" {
			said = append(said, part)
		}
	}
	return strings.Join(said, ", ")
}

// connectValue is the port and how long the attempt took.
//
// THE OUTCOME IS DELIBERATELY NOT HERE, for the same reason the response code is
// not in the resolution value one function down: it belongs in the summary, the
// line every surface renders without knowing the kind. An outcome visible only
// in a column this renderer happens to print would vanish the day a markdown
// renderer exists.
//
// The address is not repeated either - it is the row's name, printed beside it.
func connectValue(attempt report.TCPConnect) string {
	if !attempt.Outcome.Reached() {
		// Nothing was attempted, so there is no time to show. Saying "0 ms" here
		// would be a measurement of something that did not happen.
		return fmt.Sprintf("port %d", attempt.Port)
	}
	return fmt.Sprintf("port %d, %d ms", attempt.Port, attempt.DurationMS)
}

// resolutionValue is the addresses, and the time it took to get them.
//
// THE RESPONSE CODE IS DELIBERATELY NOT HERE. It belongs in the summary, which
// is the line every surface renders without knowing the kind - and a row saying
// SERVFAIL only in a column this renderer happens to print would be invisible in
// markdown the day that renderer exists.
//
// The duration rides along rather than getting a column of its own, because a
// column invites reading down it. D13: two answers' times are not comparable -
// whichever query went second benefited from whatever the first one warmed, and
// that has now been measured twice.
func resolutionValue(answer report.NameResolution) string {
	value := strings.Join(answer.Addresses, ", ")
	if answer.DurationMS <= 0 {
		return value
	}
	if value == "" {
		return fmt.Sprintf("%d ms", answer.DurationMS)
	}
	return fmt.Sprintf("%s  %d ms", value, answer.DurationMS)
}
