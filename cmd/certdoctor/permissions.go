package main

import (
	"net/url"

	"github.com/donislawdev/certdoctor/internal/adapter/dns"
	"github.com/donislawdev/certdoctor/internal/adapter/pac"
	"github.com/donislawdev/certdoctor/internal/adapter/tcp"
	"github.com/donislawdev/certdoctor/internal/core/allowed"
)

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
