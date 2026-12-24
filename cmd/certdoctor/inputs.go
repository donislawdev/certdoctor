package main

import (
	"context"
	"errors"
	"io/fs"
	"net/url"

	"github.com/donislawdev/certdoctor/internal/adapter/dns"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/allowed"
	corehandshake "github.com/donislawdev/certdoctor/internal/core/handshake"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/resolve"
	coretcp "github.com/donislawdev/certdoctor/internal/core/tcp"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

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
	var programs proxy.Programs
	if env.programs != nil {
		programs = func() proxy.Installed { return env.programs(probe.TargetOf(parsed, addressed(parsed))) }
	}
	return proxy.Input{
		Programs:  programs,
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
