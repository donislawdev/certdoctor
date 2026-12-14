package proxy

import (
	"context"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Discovery is what Windows said when this run asked where this network's
// automatic configuration script is - D29, which reopened D16 in this one form.
//
// ONLY THE ADDRESS IS ASKED FOR, NEVER THE PROXY. Windows' ready answer blocks
// for 21 seconds on a silent script server with nothing able to stop it, comes
// out of a memory of the network that probe S39 found stale three runs in a
// row, and drops the DIRECT a script falls back to. So Windows names the script
// and this layer fetches and runs it, on the road a script named in the settings
// takes - one rule for both.
//
// THE ZERO VALUE IS A DISCOVERY NOBODY PERFORMED, which is the safe direction: a
// forgotten wire leaves the layer saying discovery was not performed, never that
// it found nothing.
type Discovery struct {
	// Outcome is how the asking ended.
	Outcome DiscoveryOutcome
	// URL is the address Windows named. It means nothing unless Found.
	URL string
	// Source is how Windows found it - NamedByDHCP or NamedByDNS - and it goes
	// into the script row's named_by as it stands. It means nothing unless Found.
	Source string
	// Detail is what went wrong, in this program's words, for Failed and Broken.
	Detail string
	// DisableWpad is the machine's switch that keeps programs on WinHTTP from
	// using a discovered script: On, Off, or Unasked when it could not be read.
	//
	// IT IS READ AND NOT OBEYED - the owner's decision of 2026-12-09. Probe S39
	// measured that the asking ignores it, and Edge and Chrome do their own
	// discovery without it, so skipping discovery where it is set would leave the
	// report silent about a script the browsers on this machine may use.
	DisableWpad Tristate
}

// DiscoveryOutcome is how asking Windows ended.
type DiscoveryOutcome uint8

const (
	// DiscoveryNotPerformed - nobody asked: this platform has no way to, or no
	// readable place this machine keeps proxy settings in has discovery on.
	DiscoveryNotPerformed DiscoveryOutcome = iota
	// DiscoveryFound - Windows named a script.
	DiscoveryFound
	// DiscoveryNone - Windows found no script, through DHCP or through DNS.
	//
	// IT IS WHAT WINDOWS FOUND AT THAT MOMENT AND NOT PROOF THAT THERE IS NONE.
	// Its error 12180 is the same for a network with no script and for a DNS
	// server that did not answer inside the client's own seven seconds (probe
	// S39, run E2), so no sentence built on it says the script does not exist.
	DiscoveryNone
	// DiscoveryFailed - the asking ended with another error, which Detail names
	// by its number and never by its wording (inviolable rule 19).
	DiscoveryFailed
	// DiscoveryTimedOut - this layer's time ran out before Windows answered.
	DiscoveryTimedOut
	// DiscoveryBroken - the process this program asks through failed, which is a
	// probe of ours breaking rather than anything about this machine.
	DiscoveryBroken
)

// The named_by tokens of a script found by discovery.
//
// THEY ARE NOT Stack VALUES, for the reason NamedOnCommandLine gives: a stack is
// a place a machine keeps proxy settings in, and nobody keeps any in a DHCP
// lease. The prefix is the name of the protocol, the word a person will meet in
// their network's own documentation.
const (
	// NamedByDHCP - the address came with this machine's DHCP lease (option 252).
	NamedByDHCP = "wpad_dhcp"
	// NamedByDNS - the address came from asking DNS for the name wpad.
	NamedByDNS = "wpad_dns"
)

// discoverySources are the only ways a found script may have been found.
var discoverySources = []string{NamedByDHCP, NamedByDNS}

// Sentences about discovery.
//
// THE ONES FOR A SEARCH THAT FOUND NOTHING NEVER SAY THERE IS NO SCRIPT - see
// DiscoveryNone. They say what Windows found when this run asked.
const (
	notPerformed = "this place has automatic proxy discovery on, and certdoctor does not perform that discovery, " +
		"so a proxy found that way would not appear here"
	scriptDiscovered = "this place has automatic proxy discovery on, and when this run asked, Windows named an " +
		"automatic configuration script, which has a row of its own below"
	noneDiscovered = "this place has automatic proxy discovery on, and when this run asked, Windows found no " +
		"automatic configuration script through DHCP or DNS - that is what it found at that moment, and a DNS " +
		"server that did not answer in time looks the same to it"
	// Chromium's net/docs/proxy.md, read 2026-12-08: discovery tries DHCP first
	// and then DNS, and the DNS half asks for the single label "wpad", which the
	// resolver completes with each suffix on the search list - while WinHTTP asks
	// for wpad under the suffix of each network card. Edge uses Windows' own
	// resolver only under the policy WinHttpProxyResolverEnabled, off by default.
	browsersAskDNS = "Edge and Chrome do this discovery themselves by default: through DHCP they find what Windows " +
		"finds, but through DNS they ask for the name wpad with each DNS suffix on this machine's list, so what " +
		"they find can differ from what Windows found"
	// OBS258, measured by probe S39: the WinHTTP service answers the programs
	// that ask it from a decision it keeps per network, while this run asks
	// afresh, and that decision was found stale three runs in a row.
	serviceRemembers = "programs that get their proxy from the WinHTTP service, .NET among them, get the answer " +
		"the service remembers for this network, which can be older than what Windows found when this run asked"
	// Measured by probe S39 (F5, F9): the switch stops the service's ready answer
	// only when it was set before Windows started, and the asking this run does
	// ignores it. Microsoft's "How to disable HTTP proxy features", read
	// 2026-12-09, says browsers may rely on the Windows settings instead.
	wpadDisabled = "DisableWpad is set on this machine, so programs on WinHTTP do not use a script found this way " +
		"once Windows has started with it set, while Edge and Chrome may still use it"
	wpadUnread = "whether DisableWpad is set on this machine could not be read, so whether programs on WinHTTP use " +
		"a script found this way is not known"
	unnamedScript = "Windows was reported to have found a script without saying where it is or how it found it, " +
		"which is a gap in certdoctor rather than anything about this machine"
	noDetail = "no reason was given, which is a gap in certdoctor"
)

// Discover asks Windows where this network's automatic configuration script is,
// when a place this machine keeps proxy settings in has discovery on, and adds
// what it names to the scripts this run will ask about.
//
// IT IS A STEP OF ITS OWN, BETWEEN Read AND THE ORCHESTRATOR WIDENING THE ALLOWED
// SET. Read reaches nothing, and this step has Windows ask DHCP and DNS - so the
// address it learns has to exist before AuthoriseScripts runs, exactly like an
// AutoConfigURL read off the machine. D29 answer 3: it is authorised like a PAC
// address, because it is one.
//
// IT ASKS ONLY WHERE A PLACE SAYS DISCOVERY IS ON. A machine whose settings turn
// it off is one whose programs do not search, and asking anyway would send a
// query on its behalf that none of its programs sends.
func Discover(ctx context.Context, in Input, reading Reading) Reading {
	if in.Discover == nil || !discoveryOn(reading.lenses) {
		return reading
	}
	found := in.Discover(ctx)
	if found.Outcome == DiscoveryFound && (found.URL == "" || !slices.Contains(discoverySources, found.Source)) {
		found = Discovery{Outcome: DiscoveryBroken, Detail: unnamedScript}
	}
	reading.discovery = found
	if found.Outcome == DiscoveryFound {
		reading.scripts = scriptsNamed(in, reading.lenses, found)
		reading.Scripts = addresses(reading.scripts)
	}
	return reading
}

// discoveryOn says whether a place this machine could read has discovery on.
//
// ONE RULE FOR TWO QUESTIONS: whether to ask Windows, and whether the answer
// counts against the layer. Two copies of it could disagree, and the direction
// they would disagree in is a layer passing over a search nobody performed.
func discoveryOn(lenses []Lens) bool {
	for _, lens := range lenses {
		if lens.Read && lens.AutoDetect == On {
			return true
		}
	}
	return false
}

// settled says whether discovery gave an answer the layer may rest on.
func (d Discovery) settled() bool {
	return d.Outcome == DiscoveryFound || d.Outcome == DiscoveryNone
}

// reason is the word a layer left open by this discovery carries - D29 answer 4.
//
// A VALUE OUTSIDE THE LIST IS OURS, and it is read as the process breaking:
// nothing about the machine was learned, and probe_error is the word for that.
func (d Discovery) reason() status.Reason {
	switch d.Outcome {
	case DiscoveryNotPerformed, DiscoveryFailed:
		return status.ReasonUndetermined
	case DiscoveryTimedOut:
		return status.ReasonTimeout
	default:
		return status.ReasonProbeError
	}
}

// discoveryClause is what the layer's sentence says about discovery it left
// open, after the words "this machine".
func discoveryClause(found Discovery) string {
	if found.Outcome == DiscoveryNotPerformed {
		return "has automatic proxy discovery on, which this run did not perform"
	}
	return "has automatic proxy discovery on, and " + discoveryGap(found)
}

// discoveryGap says what went wrong with a discovery that was attempted.
//
// THE TIME LIMIT IS NAMED IN THE WORDS OF ITS SWITCH AND NOT BY ITS SPELLING.
// The switch table calls it a "limit for one layer", and both the command line
// and the window offer it - this package may not know which of them is asking
// (inviolable rule 11).
func discoveryGap(found Discovery) string {
	switch found.Outcome {
	case DiscoveryFailed:
		return "asking Windows where its automatic configuration script is failed: " + detailOf(found)
	case DiscoveryTimedOut:
		return "this layer's time ran out before Windows said where its automatic configuration script is " +
			"(a longer limit for one layer gives it room)"
	default:
		return "certdoctor's own process for asking Windows where its automatic configuration script is " +
			"failed: " + detailOf(found)
	}
}

// detailOf is the adapter's account of a failure, or our own admission that it
// gave none.
func detailOf(found Discovery) string {
	if found.Detail == "" {
		return noDetail
	}
	return found.Detail
}

// discoveryCaveats is what a place with discovery on says about it.
//
// THE TWO CAVEATS OF A SEARCH THAT FOUND NOTHING ARE THE PRICE OF ITS PASS - D29
// answer 4. A layer may now pass on an ordinary Windows machine, and what it
// passes on is what Windows found for itself: the browsers search their own way,
// and the service most programs ask answers from memory.
func discoveryCaveats(found Discovery) []string {
	switch found.Outcome {
	case DiscoveryNotPerformed:
		// OBS108, measured 2026-09-05: fAutoDetect comes back set on a machine
		// where the registry value does not exist at all, because Windows has
		// WPAD on by default. On macOS nothing performs it yet.
		return []string{notPerformed}
	case DiscoveryFound:
		return []string{scriptDiscovered}
	case DiscoveryNone:
		return []string{noneDiscovered, browsersAskDNS, serviceRemembers}
	default:
		return []string{"this place has automatic proxy discovery on, and " + discoveryGap(found) +
			" - so a proxy found that way would not appear here"}
	}
}

// discoveredCaveats is what the row of a script discovery found says about
// where it came from and who uses it.
//
// THE BROWSERS ARE NAMED ONLY WHEN DNS FOUND IT. Through DHCP they ask the lease
// Windows read, so a script found that way is theirs too.
func discoveredCaveats(found Discovery) []string {
	var caveats []string
	if found.Source == NamedByDNS {
		caveats = append(caveats, browsersAskDNS)
	}
	caveats = append(caveats, serviceRemembers)
	switch found.DisableWpad {
	case On:
		caveats = append(caveats, wpadDisabled)
	case Unasked:
		caveats = append(caveats, wpadUnread)
	case Off:
		// Nothing turns discovery off for the programs on WinHTTP, so there is
		// nothing more to say about who uses the script.
	}
	return caveats
}

// discoveryWins says whether the script discovery found and one named in this
// machine's settings send the target different ways, while the discovered one is
// the one Windows and the browsers use - D29, the owner's answer of 2026-12-09.
//
// MEASURED BY PROBE S39 (F6-F8): with both flags WinHTTP takes the discovered
// script whenever one was found and could be fetched, and the named one only
// when discovery found nothing or the wpad server was silent. Chromium's
// proxy.md documents the same order. Where DisableWpad is set, programs on
// WinHTTP stop taking it, so the sentence naming a winner would be untrue for
// them and the plain one stands.
func discoveryWins(scripts []script) bool {
	at := slices.IndexFunc(scripts, func(s script) bool {
		return s.discovery.Outcome == DiscoveryFound && s.discovery.DisableWpad != On
	})
	if at < 0 {
		return false
	}
	won := entryOf(scripts[at])
	return slices.ContainsFunc(scripts, func(s script) bool {
		return s.discovery.Outcome != DiscoveryFound && namedBySettings(s) && entryOf(s) != won
	})
}

// namedBySettings says whether a place this machine keeps proxy settings in
// named this script, rather than only the command line.
func namedBySettings(s script) bool {
	return slices.ContainsFunc(s.namedBy, func(namer string) bool { return Stack(namer).Valid() })
}
