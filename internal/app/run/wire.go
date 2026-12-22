package run

import (
	"context"

	"github.com/donislawdev/certdoctor/internal/core/handshake"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/core/proxy"
	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/core/resolve"
	"github.com/donislawdev/certdoctor/internal/core/status"
	"github.com/donislawdev/certdoctor/internal/core/tcp"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// Wiring is everything Wire needs, as one value rather than a parameter list
// that grows by one every time a layer is written.
type Wiring struct {
	// Environment is how L0 reads this machine's variables.
	//
	// IT IS HANDED IN AND NOT READ HERE, because nothing below the entry point
	// is allowed to reach the operating system. Nil is legal and not silently
	// ignored: L0 reports that it could not look, with a reason, which is the
	// answer that cannot be mistaken for a clean result.
	Environment machine.Lookup
	// Resolution is everything L1 was given by the entry point.
	Resolution resolve.Input
	// Proxy is everything L2 was given.
	//
	// IT NEEDS NOTHING FROM THE LAYER ABOVE IT, which is why there is no seam
	// here and why this field is complete when the entry point builds it. What a
	// machine keeps in its proxy settings does not depend on what a name resolved
	// to, so wiring one to the other would weld two layers together for no
	// answer.
	Proxy proxy.Input
	// Reach is everything L3 was given, EXCEPT the addresses: those do not exist
	// until L1 has run, and Wire supplies them below.
	Reach tcp.Input
	// Handshake is everything L4 was given, EXCEPT the addresses. The same seam
	// again, one layer further along: L3 produces them and Wire supplies them.
	//
	// ITS ServerName MUST BE THE RAW HOST FROM THE TARGET, never the masked one.
	// That name goes out in SNI and decides which certificate the server chooses,
	// so a run under --redact would otherwise ask every server on earth for a
	// certificate issued to [host-1].
	Handshake handshake.Input
	// Trust is everything L5 was given, EXCEPT the presented chain: that does not
	// exist until L4 has run, and Wire supplies it below. The same seam a third
	// time, which is the point - no layer learns the shape of the one above it.
	Trust trust.Input
	// Authorise is told the addresses L1 found, before L3 is asked to connect to
	// any of them.
	//
	// IT IS A FUNCTION FROM THE ENTRY POINT BECAUSE THE SET OF PLACES THIS RUN
	// MAY REACH IS ASSEMBLED THERE - inviolable rule 16 - and because turning an
	// address into something dialable means joining it to a port, which is work
	// this package may not do: internal/app may not import net, and the layer
	// guard says so by name.
	//
	// A nil one is legal and means nothing is authorised, so L3 refuses every
	// address and says which rule refused it. That is the safe direction: a
	// forgotten wire cannot widen what this program may reach.
	Authorise func([]string)
	// AuthoriseScripts is told the automatic configuration scripts L2 found this
	// machine naming, before any of them is fetched.
	//
	// IT IS A SECOND CALLBACK RATHER THAN A SECOND USE OF THE ONE ABOVE because
	// the two widen the set for different reasons, and inviolable rule 16 lists
	// those reasons separately - a script address is the fifth derivation and an
	// address a name resolved to is the third. The set records which reason let
	// each entry in, and one callback serving both would have to guess.
	//
	// A nil one is legal and means no script this MACHINE names is authorised, so
	// fetching one is refused and the row says the bytes never arrived. That is
	// the safe direction: a forgotten wire cannot widen what this program may
	// reach.
	AuthoriseScripts func([]string)
	// AuthoriseProxies is told the proxies L2 concluded this URL would go
	// through, before any of them is asked whether it wants credentials.
	//
	// IT IS TOLD ONLY WHAT WILL ACTUALLY BE ASKED. proxy.Result.Dialable leaves
	// out the endpoints the layer declined - a SOCKS proxy, an address with no
	// port - so this program does not gain permission to reach an address nothing
	// was ever going to contact.
	//
	// A nil one is legal and means nothing is authorised, so every endpoint comes
	// back unasked with a sentence saying so.
	AuthoriseProxies func([]string)
}

// Wire returns the behaviour of every declared layer: the ones that are written
// doing their work, and any that are not saying so. Since ADR108 took L6 and L7
// out of the registry, every declared layer is written.
//
// IT IS BUILT ON TOP OF NotImplemented RATHER THAN BESIDE IT. The unwritten
// layers keep answering exactly as before, and a ninth layer added to the
// registry still cannot appear in the report without a row, because the base is
// still built from the registry rather than listed here by hand.
//
// THE ONE PIECE OF STATE HERE IS THE SEAM BETWEEN TWO LAYERS, and it is worth
// knowing about before anything in this walk goes parallel. L1 finds the
// addresses; L3 connects to them; they exist only in between. The orchestrator
// walks layers in registry order, sequentially - ADR15 - so L1 has finished
// before L3 is called, and that ORDER IS NOW LOAD-BEARING rather than an
// implementation detail. A test pins it.
//
// The alternative was for L3 to import L1 and ask it directly, which needs no
// state and welds the two layers together: L3 would then know how a DNS answer
// is shaped, and neither could move without the other.
func Wire(w Wiring) Layers {
	s := &seams{w: w}
	layers := NotImplemented()
	layers[layer.Context] = func(context.Context) Answer {
		return answerFrom(machine.Read(w.Environment))
	}
	layers[layer.Resolution] = s.resolution
	layers[layer.Proxy] = s.proxy
	layers[layer.TCP] = s.reach
	layers[layer.TLS] = s.handshake
	layers[layer.TrustMatrix] = s.trust
	return layers
}

// seams is what one layer of a walk hands to a later one, and the layers that
// write and read it. One value belongs to one call of Wire, so two walks share
// nothing.
//
// NOTHING IS WRITTEN HERE UNTIL THE ANSWER HAS SURVIVED ITS OWN CONTRACT - every
// method below asks contractBreach first. The orchestrator judges an answer
// AFTER the method returns, and one that breaks the contract has every finding
// thrown away. What such an answer found must not reach the next layer either.
type seams struct {
	w Wiring
	// resolved is what L1 found, for L3 to connect to.
	resolved []string
	// given travels beside resolved: whether L1 was handed an address rather than
	// a name, so that L3 does not say a name resolved to it - ADR162.
	given bool
	// connected is which of those accepted a connection, for L4.
	connected []string
	// presented is the chain L4 shows, for L5 to judge, with whether the server
	// sent all of it, its leaf as the report shows it, and how many other
	// addresses presented another chain.
	presented [][]byte
	whole     bool
	leaf      *report.Certificate
	others    int
}

// resolution is L1.
//
// It receives a context carrying the layer's deadline, which is where its
// budget arithmetic starts. Everything else it needs arrived in the Input the
// entry point built - the ports, the raw host, and this machine's resolvers,
// which had to be enumerated before the walk so the masking could be told
// about them.
func (s *seams) resolution(ctx context.Context) Answer {
	result := resolve.Ask(ctx, s.w.Resolution)
	answer := answerFromResolution(result)
	// HERE THE GATE IS NOT TIDINESS - IT IS INVIOLABLE RULE 16. This used to
	// widen the set of places this program may connect to from an answer the
	// orchestrator was about to throw away: a layer the run had just called
	// unusable was still deciding where the run may dial. Whatever else that set
	// is, it cannot be built out of data the program itself refused.
	if contractBreach(answer) != "" {
		return answer
	}
	s.resolved = result.Addresses
	s.given = result.GivenAsAddress
	// AUTHORISED HERE, BEFORE L3 EXISTS AS A POSSIBILITY, and never inside
	// L3 itself. A layer that adds its own targets to the allowed set is a
	// layer permitting itself, which would make the set a description of what
	// happened rather than a rule about what may.
	if s.w.Authorise != nil {
		s.w.Authorise(s.resolved)
	}
	return answer
}

// proxy is L2.
//
// IT HAS NO SEAM WITH THE LAYERS AROUND IT AND TWO INSIDE ITSELF, which is
// worth stopping on because no other layer here is shaped that way. Nothing
// above it produces what it reads and nothing below it consumes what it
// finds: L3 connects to the addresses L1 found whether a proxy is configured
// or not, because reading a proxy variable must never change where this
// program connects - docs/14 section 3, checked from outside by the bench.
//
// THE TWO SEAMS INSIDE IT ARE BOTH THERE FOR ONE REASON: SOMEBODY HAS TO
// WIDEN THE ALLOWED SET, AND IT MAY NOT BE THE LAYER. Everything this layer
// reaches is learned DURING the walk - the address of a script this machine
// names, and the proxies its reading arrives at - so neither can be in the
// set before it starts. A layer that added its own targets would be a layer
// permitting itself, and the set would become a description of what happened
// rather than a rule about what may. So the reading happens, this function
// authorises what it named, the answer is formed, and only then is anything
// asked of a proxy.
//
// THE WIDENING SCANNER CANNOT SEE EITHER CALL, AND THAT IS SAID HERE RATHER
// THAN LEFT TO BE DISCOVERED. It reads calls to Allow, and both of these are
// function values the entry point built - the same blind spot its own comment
// names about Authorise. So this is a rule kept by argument, and the argument
// is in the paragraph above it.
func (s *seams) proxy(ctx context.Context) Answer {
	reading := proxy.Read(ctx, s.w.Proxy)
	// DISCOVERY BEFORE THE WIDENING, so a script Windows names joins the
	// addresses authorised below on the footing of one the settings name -
	// D29 answer 3.
	reading = proxy.Discover(ctx, s.w.Proxy, reading)
	// AUTHORISED BEFORE THE FETCH AND NOT AFTER IT, which is the whole
	// reason Read exists apart from Ask. Until this slice, a script address
	// read off THIS MACHINE was fetched without ever being added to the
	// allowed set: the entry point could only add one the user typed, so on
	// a Windows machine holding an AutoConfigURL the fetch was refused by
	// this program's own rule and the row said only that the bytes never
	// arrived. Rule 16 lists a PAC address among the five things this run
	// may derive, and this is where the machine's own now gets derived.
	if s.w.AuthoriseScripts != nil {
		s.w.AuthoriseScripts(reading.Scripts)
	}
	result := proxy.Ask(ctx, s.w.Proxy, reading)
	answer := answerFromProxy(result)
	// THE SAME GATE AS L1, FOR THE SAME REASON - inviolable rule 16. An
	// answer the orchestrator is about to throw away must not decide where
	// this run may dial, and here it would decide it twice over: which
	// proxies exist, and which of them get asked a question.
	if contractBreach(answer) != "" {
		return answer
	}
	if s.w.AuthoriseProxies != nil {
		s.w.AuthoriseProxies(result.Dialable())
	}
	return answerFromProxy(proxy.Challenge(ctx, s.w.Proxy, result))
}

// reach is L3, and it fills THE SECOND SEAM, DELIBERATELY THE SAME SHAPE AS THE
// FIRST. It answers which addresses accepted a connection, and L4 hand shakes
// with those and no others - ADR45. An address that refused has nothing to hand
// shake with, and a row about it would report our own arithmetic as a fact about
// somebody's TLS.
func (s *seams) reach(ctx context.Context) Answer {
	in := s.w.Reach
	in.Addresses = func() []string { return s.resolved }
	in.GivenAsAddress = func() bool { return s.given }
	result := tcp.Ask(ctx, in)
	answer := answerFromReach(result)
	// The same gate, for the same reason, and here it also keeps L4 from
	// being handed an empty list by a layer that was thrown away - which
	// reads to L4 exactly like "nobody accepted a connection".
	if contractBreach(answer) != "" {
		return answer
	}
	s.connected = result.Connected
	return answer
}

// handshake is L4.
func (s *seams) handshake(ctx context.Context) Answer {
	in := s.w.Handshake
	in.Addresses = func() []string { return s.connected }
	result := handshake.Ask(ctx, in)
	answer := answerFromHandshake(result)
	// The same gate again. A chain that came back inside an answer this run
	// refused is a chain no store should be asked about, and L5 would have
	// judged it without ever learning where it came from.
	if contractBreach(answer) != "" {
		return answer
	}
	s.presented, s.whole, s.leaf, s.others = result.Presented, result.ChainWhole, result.Leaf, result.OtherChains
	return answer
}

// trust is L5, at THE THIRD SEAM. L4 says what the server presented, L5 says
// what each store on this machine makes of it - and it judges the SAME chain the
// report shows, never a different one. An empty slice means no handshake
// completed, which L5 reports as nothing to judge rather than as a store failing.
//
// IT IS ALSO HANDED WHETHER THAT CHAIN WAS WHOLE, and that half is what keeps a
// remediation command off a row that is red through no fault of this machine.
// Both are read at walk time from the same run of L4, so they cannot describe
// two different handshakes.
//
// AND THE LEAF ITSELF, rendered once by L4 rather than twice. Who signed a chain
// is a question about that one certificate, and the issuer and fingerprint the
// report already shows are the answer.
func (s *seams) trust(ctx context.Context) Answer {
	in := s.w.Trust
	in.PresentedChain = func() [][]byte { return s.presented }
	in.ChainComplete = func() bool { return s.whole }
	in.PresentedLeaf = func() *report.Certificate { return s.leaf }
	// AND HOW MANY OTHER ADDRESSES PRESENTED ANOTHER CHAIN - ADR114, B02, so the
	// matrix, which judges this one, says it judged this one.
	in.OtherChains = func() int { return s.others }
	return answerFromTrust(trust.Ask(ctx, in))
}

// answerFrom carries a core result across into what the orchestrator expects.
//
// IT IS THE WHOLE OF THE BOUNDARY AND IT DELIBERATELY DOES NOTHING ELSE. It does
// not mask, because evidence crosses this line raw and the assembly path takes
// credentials out of it once - ADR18. It does not grade, because the grade was
// worked out in the core where it can be tested on recorded evidence - ADR7. And
// it does not attach an identifier, because a layer never gets to say which
// layer it is; the orchestrator reads that off the registry.
//
// The findings slice is passed along as it is, nil and all. Nil means the layer
// did not look and an empty slice means it looked and found nothing, and the
// orchestrator's own copy is what keeps those two apart from here on - ADR20.
func answerFrom(result machine.Result) Answer {
	return answerOf(result.Status, result.Reason, result.Detail, result.Findings)
}

// answerFromResolution is the same boundary for L1.
//
// EACH LAYER HAS ITS OWN RESULT TYPE AND THEY SHARE ONE CROSSING, and the second
// half of that sentence was written by the mutation register rather than by
// judgement. This started as a copy of the function above, with a comment
// arguing that two small functions cannot drift. What it actually did was make
// three EXISTING entries ambiguous - the same rule now matched in two places, so
// each of them reported SKIP and stopped proving anything. A duplicated rule
// duplicates itself for the register too, and the register says so by going
// quiet.
//
// So the rule lives once, in answerOf, and both layers go through it.
func answerFromResolution(result resolve.Result) Answer {
	return answerOf(result.Status, result.Reason, result.Detail, result.Findings)
}

// answerFromProxy is the same boundary for L2.
func answerFromProxy(result proxy.Result) Answer {
	return answerOf(result.Status, result.Reason, result.Detail, result.Findings)
}

// answerFromReach is the same boundary for L3.
func answerFromReach(result tcp.Result) Answer {
	return answerOf(result.Status, result.Reason, result.Detail, result.Findings)
}

// answerFromHandshake is the same boundary for L4.
//
// FOUR LAYERS NOW GO THROUGH ONE CROSSING, and that is the point rather than a
// coincidence. The first two started as copies of each other, with a comment
// arguing two small functions could not drift; what they actually did was make
// three EXISTING mutation entries ambiguous, so each reported SKIP and stopped
// proving anything. The rule lives once, in answerOf.
func answerFromHandshake(result handshake.Result) Answer {
	return answerOf(result.Status, result.Reason, result.Detail, result.Findings)
}

func answerFromTrust(result trust.Result) Answer {
	answer := answerOf(result.Status, result.Reason, result.Detail, result.Findings)
	answer.Notes = result.Notes
	return answer
}

// answerOf is the crossing itself: four fields, carried across unchanged.
//
// It masks nothing (ADR18), grades nothing (ADR7) and attaches no identifier -
// a layer never gets to say which layer it is. The findings slice is passed
// along as it is, NIL AND ALL: nil means the layer did not look and an empty
// slice means it looked and found nothing (ADR20).
func answerOf(state status.Status, reason status.Reason, detail string, findings []report.Finding) Answer {
	return Answer{Status: state, Reason: reason, Detail: detail, Findings: findings}
}
