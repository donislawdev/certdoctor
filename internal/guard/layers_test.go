package guard

import (
	"fmt"
	"path"
	"strings"
	"testing"
)

// The layer map. Nothing points upwards: the core knows neither the orchestrator
// nor any adapter, and the orchestrator takes its ports as parameters rather
// than importing the things that implement them.
//
// A package that matches no prefix here is itself a violation. Without that the
// map would quietly stop covering the tree as new directories appear, and a
// guard covering less than it claims is worse than no guard.
var layerMap = []layerRule{
	{
		// The innermost layer. Nothing of ours sits below it, and the standard
		// library it may use is a closed list - closedStdlib.
		location:       "internal/core/",
		mayImportBelow: nil,
	},
	{
		// The orchestrator, with a closed list of its own in closedStdlib.
		location:       "internal/app/",
		mayImportBelow: []string{"internal/core/"},
	},
	{
		// The adapters see the core and nothing above it. They could also see the
		// orchestrator until 2026-11-11, and none of them ever did: an adapter
		// is what the orchestrator is handed as a port, so an adapter reaching
		// back for the orchestrator would turn the ports inside out. The door was
		// found by the check that every door in this map is used.
		//
		// Of the tools they see the contract (ADR141 point 5): the renderer
		// draws every tool's outcome from its shape, and no adapter runs a
		// tool - only the entry point joins a tool to its code.
		//
		// And the rules about a certificate that L4 and the cert tool share
		// (ADR146 decision 2): how a name is spelled, what a fingerprint is
		// over, what self-signed and issued-by mean. They are one package so
		// the report and the tool cannot answer the same certificate twice
		// differently - the owner chose that over a copy held by a test.
		//
		// And what a run of the command line in a process of its own leaves
		// behind, which childprocess answers with.
		//
		// And what a person allows AI assistants to do, which consent keeps on
		// the disk (ADR195).
		location: "internal/adapter/",
		mayImportBelow: []string{"internal/core/", "internal/tool/spec/", "internal/tool/certfacts/", "internal/child/",
			"internal/assistants/"},
	},
	{
		// The guards check the repository, so they depend on nothing in it.
		location:       "internal/guard/",
		mayImportBelow: nil,
	},
	{
		// THE TOOLS (D23, ADR141), a layer beside the core rather than inside
		// it: the core grades a run of this machine, a tool judges bytes a
		// person hands it, and neither knows the other. The one thing of the
		// core a tool names is the status vocabulary, because a tool's checks
		// speak the same four statuses as the report (inviolable rule 20) and a
		// second copy of a closed list is how two lists drift apart.
		location:       "internal/tool/",
		mayImportBelow: []string{"internal/core/status/"},
	},
	// One run of the command line as the surfaces that start it see it. Of the
	// core it knows the switches alone, for the largest report --from reads.
	{location: "internal/child/", mayImportBelow: []string{"internal/core/switches/"}},
	// A report as the surfaces that run the command line read it back: the
	// window, and the server for AI assistants. It knows the document and, of
	// the core, the status vocabulary alone.
	{location: "internal/document/", mayImportBelow: []string{"internal/core/status/"}},
	// What a person allows AI assistants to do and how an assistant app is told
	// of this program, as rules without the disk, with a closed list of its own
	// in closedStdlib. Of the core it knows how a name is spelled on the wire,
	// so its list of hosts and a diagnosis read one host one way (ADR195).
	{location: "internal/assistants/", mayImportBelow: []string{"internal/core/idna/"}},
	// The Model Context Protocol, which knows nothing of certificates (ADR195).
	{location: "internal/mcp/protocol/"},
	{
		// The server for AI assistants (ADR195), a surface like the window: it
		// knows a report as the document the command line writes, a run as a
		// process, and the tools by their contract. Of the core it names the
		// registries an assistant asks about, and neither what grades evidence
		// nor any adapter - every way out is handed to it by the entry point.
		location: "internal/mcp/",
		mayImportBelow: []string{"internal/assistants/", "internal/child/", "internal/document/",
			"internal/tool/spec/", "internal/core/exitcode/", "internal/core/layer/", "internal/core/machine/",
			"internal/core/status/", "internal/core/switches/"},
	},
	// THE WINDOW, ONE FLOOR PER PACKAGE (D21, ADR121, ADR122). It is the one
	// part of the tree that knows the toolkit, and it knows the report only as
	// the document the command line writes - so the only things of the core it
	// may name are the status vocabulary, which is that document's contract as
	// much as the core's (ADR6), the command line's switches, which are the
	// contract of what a run can be asked for and which the window's form is
	// built from (ADR121 point 3), and its exit codes, which are the contract of
	// how a run ended (ADR3). Each package is its own floor rather than the
	// window being one layer, because the window's packages do import each
	// other and the direction between them is the point: a part does not know
	// the screen it stands on, a screen does not know the catalogue that shows
	// it (GUI rule 9). Written as packages with a closing slash, and matched
	// against the imported package with one added, so naming look does not
	// also admit a package called lookalike.
	{location: "internal/gui/fonts/"},
	{location: "internal/gui/words/"},
	{location: "internal/gui/request/", mayImportBelow: []string{"internal/core/switches/", "internal/gui/words/"}},
	// What the window keeps between two starts, without the toolkit and
	// without the disk (D32, ADR187): the rules, which the entry point asks
	// and the screens draw.
	{
		location:       "internal/gui/settings/",
		mayImportBelow: []string{"internal/core/switches/", "internal/gui/request/", "internal/gui/words/"},
	},
	// The run from the request to the answer, without the toolkit. It names
	// the command line's exit codes, the third contract of the command line
	// the window may know - the owner's decision of 2026-11-09 - so that a
	// refusal of the options is told apart from a run that broke without a
	// second copy of the frozen table (ADR3).
	{
		location: "internal/gui/flow/",
		mayImportBelow: []string{"internal/core/exitcode/", "internal/child/", "internal/document/", "internal/gui/request/",
			"internal/gui/words/", "internal/tool/spec/"},
	},
	{location: "internal/gui/look/", mayImportBelow: []string{"internal/gui/fonts/"}},
	// The system's own folder window (ADR178). It knows the system and neither
	// the toolkit nor any other package of the window, so the program is what
	// puts the two together.
	{location: "internal/gui/chooser/"},
	{
		location:       "internal/gui/parts/",
		mayImportBelow: []string{"internal/gui/look/", "internal/gui/words/", "internal/document/"},
	},
	{
		// The screens draw the tools from the tools' contract (ADR141 point
		// 11) - the list, a tool's inputs, the blocks of its answer - and
		// from it alone: a tool's code is never in the window.
		location: "internal/gui/screens/",
		mayImportBelow: []string{"internal/gui/parts/", "internal/gui/look/", "internal/gui/words/", "internal/document/",
			"internal/gui/request/", "internal/gui/settings/", "internal/tool/spec/",
			// What AI assistants may do and the apps they come in (ADR195), which
			// the Settings screen shows: rules and names, and no way to change them.
			"internal/assistants/"},
	},
	{
		location: "internal/gui/catalogue/",
		mayImportBelow: []string{"internal/gui/screens/", "internal/gui/parts/", "internal/gui/look/",
			"internal/gui/words/", "internal/document/"},
	},
	// EVERY ENTRY POINT HAS A RULE OF ITS OWN, and there is no rule for cmd/ as a
	// whole. Until 2026-11-11 there was one, and it gave every command - the
	// bill of materials too, which reads nothing but the module root - the whole
	// core and every adapter. A new command now sits outside the map until
	// somebody writes down what it may see, which is the one moment that
	// decision is cheap.
	{
		// The command line's wiring. It is allowed to see every layer because
		// that is its job.
		location: "cmd/certdoctor/",
		mayImportBelow: []string{"internal/core/", "internal/app/", "internal/adapter/", "internal/tool/",
			"internal/mcp/", "internal/assistants/", "internal/child/"},
		mayImportRoot: true,
	},
	{
		// The generator of the bill of materials (ADR116). It reads the version
		// and the licence from the module root and nothing of the program.
		location:      "cmd/sbom/",
		mayImportRoot: true,
	},
	{
		// The writer of the website's facts. It prints what the program says
		// about itself - switches, exit codes, layers, statuses, the
		// variables L0 reads, the trust stores L5 asks and the tools - and runs
		// none of the diagnosis, so it sees those six registries, the tools'
		// contract and the module root for the version, and nothing that
		// connects, reads the machine or renders. The trust layer is a registry
		// here only: it asks a store through a probe the caller hands it, and
		// this hands it none. The one tool it runs is the NO_PROXY tester, on
		// lists and addresses written in it: the tester reads no environment
		// and connects to nothing (ADR147), and its answers are the website's
		// table of how each program reads NO_PROXY - the owner's decision of
		// 2026-11-18 that the table comes from the program, not by hand.
		location: "cmd/sitefacts/",
		mayImportBelow: []string{"internal/core/switches/", "internal/core/exitcode/", "internal/core/layer/",
			"internal/core/status/", "internal/core/machine/", "internal/core/trust/", "internal/tool/spec/",
			"internal/tool/noproxy/"},
		mayImportRoot: true,
	},
	{
		// The window's entry point (D21). It knows the command line only
		// through the document it writes (ADR121), so it sees the window's own
		// packages, the icon and the module root for the version - never the
		// core or the run - and three adapters: the one that writes, so its
		// settings are written by the program's one writer rather than by a
		// second beside it (ADR187), the one that runs the command line, and
		// the one that reads the account's variables it is run with. The
		// command line's entry point is not given the window, because its own
		// rule does not name it.
		location: "cmd/certdoctor-gui/",
		mayImportBelow: []string{"internal/gui/", "internal/child/", "internal/document/", "assets/icon/",
			"internal/adapter/output/", "internal/adapter/childprocess/", "internal/adapter/account/",
			// The file with what AI assistants may do, which the Settings screen
			// changes as "certdoctor mcp allow" does, and the question whether a
			// folder is on another computer (ADR195).
			"internal/assistants/", "internal/adapter/consent/", "internal/adapter/file/"},
		mayImportRoot: true,
	},
	{
		// The application's picture as bytes, beside the file it embeds
		// (ADR117). It imports nothing.
		location: "assets/icon/",
	},
}

// packageDoors are doors for ONE package through its layer's wall: the package
// named, and none of its children or of its neighbours, may import what is
// listed below its layer.
//
// THEY ARE NOT RULES OF THE LAYER MAP, and that is their point. A rule for the
// package itself would be the most specific rule for its files and would take
// over from its layer's - the layer's sideways edges, and the closed list of the
// standard library its layer keeps (closedStdlib), which is looked up by the
// rule. A door leaves both standing and opens one thing more.
var packageDoors = map[string][]string{
	// The NO_PROXY tester asks the readings L2 asks (ADR147 decision 1), so the
	// tool and the diagnosis answer one list one way. The rest of the tools
	// stay where the layer puts them, seeing the status vocabulary only.
	"internal/tool/noproxy": {"internal/core/proxy/"},
}

// rootRule covers the package sitting directly in the module root.
//
// It is not in layerMap because it cannot be described by a path prefix: an
// empty prefix matches every file in the tree, which would turn the "outside
// the declared layer map" violation into something that can never fire.
//
// Why such a package exists at all: Go's embed directive cannot reach a parent
// directory, so the licence text at the repository root can only be embedded by
// a package beside it. That package carries the licence and the version and
// must stay a leaf - it imports nothing of ours, and only the entry point
// imports it.
var rootRule = layerRule{location: "", mayImportBelow: nil}

// intraLayerEdges lists the imports allowed BETWEEN packages of the same layer.
//
// Sideways edges are forbidden by default, and this is the list of exceptions.
// It had two entries when this sentence was last true of it and said it was
// empty - corrected 2026-08-05. A comment counting the thing below it is a
// comment that goes stale on the next edit, so this one no longer counts.
//
// Why the default is a ban rather than a permission. Two adapters importing each
// other is "the core does not know the interface" broken one floor down: a probe
// that reaches for the renderer decides how it will look, and the renderer stops
// being the single place that knows. The layer test would not see it, because
// the direction is technically not upwards.
//
// The exception list lives here rather than in prose, so that adding an edge in
// code without declaring it is visible. A sideways edge is sometimes right - it
// is never accidental.
var intraLayerEdges = map[string][]string{
	// The report is the structure assembled out of the core's three closed
	// vocabularies, so the arrow runs from it to them and can never run back:
	// none of the three knows a report exists.
	//
	// The alternative was one flat core package holding vocabularies and
	// structure together, which needs no declaration and gives up the thing the
	// declaration buys - the day somebody makes status depend on report, that
	// is a cycle the compiler catches, and the day somebody makes exitcode
	// depend on layer, this list is what catches it.
	"internal/core/report": {
		"internal/core/status",
		"internal/core/layer",
		"internal/core/exitcode",
	},
	// L0 builds findings and grades itself, so it needs the shape of a finding
	// and the vocabulary of statuses. The arrow runs one way and cannot run
	// back: neither report nor status knows a machine context exists.
	//
	// Why the assessment lives here at all, rather than in the orchestrator
	// where no edge would be needed. Working a verdict out of evidence is the
	// core's job - ADR7 - precisely so it can be tested on recorded evidence
	// instead of on a broken machine. Moving it one floor up would buy a shorter
	// list here and pay for it with the one rule that makes assessment testable.
	//
	// The alternative was for this package to declare its own variable type and
	// let the orchestrator turn it into a finding. That needs no declaration and
	// gives up more than it saves: a second description of a shape that is a
	// frozen public contract, and the choice of source moved to a layer that
	// never looked at the machine.
	"internal/core/machine": {
		"internal/core/report",
		"internal/core/status",
	},
	// L1 asks resolvers and grades what came back, so it needs the same two as
	// L0 plus the packet codec. The arrow runs one way and cannot run back: none
	// of the three knows a layer exists.
	//
	// WHY dnsmsg IS A SEPARATE PACKAGE AND THEREFORE A DECLARED EDGE, rather
	// than a file inside this one. It is the only code in this program that
	// parses bytes arriving from the network, and a boundary buys it a coverage
	// floor of its own, a fuzz target of its own, and the property that nothing
	// else in the tree can quietly grow a second way of reading a packet. The
	// alternative - folding it in here - needs no declaration and gives all three
	// of those up.
	"internal/core/resolve": {
		"internal/core/dnsmsg",
		"internal/core/report",
		"internal/core/status",
	},
	// L3 opens a connection per address and grades what came back, so it needs
	// the same two as L0 and L1 and nothing else. The arrow runs one way and
	// cannot run back.
	//
	// WHAT IS DELIBERATELY NOT HERE IS THE INTERESTING PART: this layer does
	// NOT import internal/core/resolve, although the addresses it connects to are
	// the ones L1 found. A layer importing the layer before it would turn a
	// pipeline into a chain welded at both ends - L3 would know how DNS answers
	// are shaped, and moving either would move both. The addresses arrive instead
	// as a function in this layer's own Input, which the entry point supplies, so
	// the two layers share a list of strings and no types at all.
	// L4 completes a handshake per address and grades what the server presented,
	// so it needs the same two vocabularies as L3 and the same shared fan-out.
	//
	// IT DOES NOT IMPORT L1 OR L3, and that is the pipeline staying a pipeline.
	// The addresses arrive as a function in this layer's own Input, supplied by
	// the entry point, so L4 and L3 share a list of strings and no types at all -
	// exactly the seam P5a drew, for the same reason.
	"internal/core/handshake": {
		"internal/core/report",
		"internal/core/status",
		"internal/core/fanout",
	},
	// L2 reads every place this machine keeps proxy configuration and grades what
	// they add up to, so it needs the same two vocabularies as every other layer
	// and nothing else. The arrow runs one way and cannot run back: neither
	// report nor status knows a proxy exists.
	//
	// WHY THE LAYER LIVES IN THE PACKAGE THAT HOLDS THE RULES, rather than in one
	// of its own. It is the shape L1 and L5 already have - resolve holds both the
	// DNS rules and the layer, trust holds both the store rules and the layer -
	// and the alternative costs MORE declaration here, not less: a separate
	// package would need this edge plus a second one to reach the rules.
	//
	// internal/core/pac WAS WRITTEN HERE AS "DELIBERATELY NOT PRESENT" AND THE
	// PREDICTION DID NOT SURVIVE THE CASE IT WAS ABOUT. It stood here from the
	// slice that built this layer, arguing that an evaluator's result should
	// arrive through a port carrying this layer's own types, the way L3, L4 and
	// L5 receive addresses and chains. The half of it that was right is kept:
	// the FETCHING and the ENGINE are still behind a port, so nothing here
	// imports internal/adapter/pac and this package still reaches no network and
	// runs nobody's code.
	//
	// WHAT THE PREDICTION MISSED IS THAT internal/core/pac IS NOT A LAYER. It is
	// a vocabulary and a set of rules for reading somebody else's format, which
	// is what internal/core/dnsmsg is to L1 - and that edge is declared four
	// entries down for exactly this reason. Those seams carry DATA between
	// layers; this carries a CLOSED LIST, and a closed list is the one thing
	// this tree has measured itself unable to hold in two places: seven outcome
	// literals declared again here would put the same strings in two files, and
	// the mutation register compares text, so an entry aimed at either becomes
	// ambiguous and reports SKIP while looking like proof. That is OBS50, which
	// this tree has now measured six times.
	//
	// SO THE EDGE IS ONE LINE AND THE ALTERNATIVE WAS A SECOND COPY OF A
	// VOCABULARY. Declared rather than smoothed over: the sentence that used to
	// stand here was a decision, and replacing it is one too.
	"internal/core/proxy": {
		"internal/core/report",
		"internal/core/status",
		"internal/core/pac",
	},
	// L5 needs the report contract to shape its evidence and the status
	// vocabulary to grade it. It does NOT import internal/core/handshake: the
	// presented chain arrives through a port on Input, the same seam L4 uses for
	// addresses, so no layer learns the shape of the one above it.
	"internal/core/trust": {
		"internal/core/report",
		"internal/core/status",
		// The shared fan-out, for the runtime families rather than for addresses
		// - ADR118, decided by the owner after OBS203 measured Java starved by
		// the share arithmetic. The same edge as L3 and L4 and for ADR45's
		// reason: one promise about running side by side, kept in one place.
		"internal/core/fanout",
	},
	"internal/core/tcp": {
		"internal/core/report",
		"internal/core/status",
		// The shared fan-out. L3 and L4 make the same promise about the same
		// addresses - results placed by position, at most eight at a time, every
		// goroutine waited for - and ADR45 says that promise lives in ONE place
		// rather than being written out twice. A copy of a rule that already has
		// mutation entries disarms them and reports SKIP, which is the measured
		// shape of OBS50.
		"internal/core/fanout",
	},
	// The DNS plumbing takes a dialler and the dialler carries the rule about
	// where this program may connect, so the arrow runs from the thing that uses
	// a socket to the thing that decides whether it may have one. It cannot run
	// back: dial knows nothing about DNS and holds no net import of its own.
	//
	// The alternative was for the entry point to hand Exchange a bare function
	// instead of dial.Dialer. That needs no declaration and gives up the type
	// that says "this dialler has been through the guard" - and a bare func is
	// exactly what an unguarded one would look like too.
	//
	// The file port is the second edge and it is there for ONE call: on a
	// unix-like system this machine's resolvers are read out of /etc/resolv.conf,
	// and that path has to go through the port that judges it before anything
	// opens it. It is not an optional convenience - resolv.conf is a symbolic
	// link on WSL and on any systemd machine, and a link into a mount from
	// another host is a remote path wearing a local name.
	"internal/adapter/dns": {"internal/adapter/dial", "internal/adapter/file"},
	// The git probe reads config files and a CA bundle, and it does so through
	// the file port so the refusal rule stays in ONE place - ADR25, ADR35. It is
	// why this probe is not on fileReadAllowlist: it never opens anything itself.
	// The git probe consumes the SHARED verifier in internal/adapter/probe rather
	// than carrying its own - one rule, one place, OBS50. It reads through the
	// file port for the same reason.
	"internal/adapter/probe/git": {"internal/adapter/file", "internal/adapter/probe"},
	// java and curl consume the same shared verifier and the same process port.
	// Neither carries a copy of either rule - one place, OBS50.
	"internal/adapter/probe/java": {"internal/adapter/file", "internal/adapter/probe"},
	"internal/adapter/probe/curl": {"internal/adapter/file", "internal/adapter/probe"},
	// node consumes the same walk over PATH, the same process port and the same
	// verifier, with the self-signed rule ADR111 part 3 added to it there rather
	// than copied here. It opens nothing itself: the file port only finds the
	// binaries.
	"internal/adapter/probe/node": {"internal/adapter/file", "internal/adapter/probe"},
	// python consumes the walk without its folding, the same process port, both
	// anchor rules of the shared verifier and the hashed-directory reader beside
	// the platform store's directories - ADR112. It opens files through the port
	// it is handed, to follow a script or an alias to its interpreter.
	"internal/adapter/probe/python": {"internal/adapter/file", "internal/adapter/probe"},
	// dotnet consumes the same walk over PATH, aliases included, and the same
	// rule for telling two files apart - ADR170. It starts nothing and reads
	// nothing: its rows take the answer of this account's store.
	"internal/adapter/probe/dotnet": {"internal/adapter/file", "internal/adapter/probe"},
	// openssl consumes the same walk over PATH, the same reader of hashed
	// directories and the same anchor rule as python - ADR192. It asks each
	// program about its own list and never about a server.
	"internal/adapter/probe/openssl": {"internal/adapter/file", "internal/adapter/probe"},
	// carrier consumes the same walk over PATH, the same readers of settings and
	// both anchor rules of the shared verifier - ADR183. It starts nothing: which
	// list a program reads is decided by files and variables alone.
	"internal/adapter/probe/carrier": {"internal/adapter/file", "internal/adapter/probe"},
	// The platform store on Linux is a bundle and the directories beside it -
	// ADR104 - read through the same file port and judged by the same shared
	// verifier as the three above. Windows asks crypt32 and uses neither.
	"internal/adapter/probe/systemstore": {"internal/adapter/file", "internal/adapter/probe"},
	// L4's handshake needs the address spelled the ONE way the allowed set was
	// given it, and that spelling lives in the connection adapter as tcp.Target.
	// The arrow runs from the newer plumbing to the older, and cannot run back:
	// nothing under internal/adapter/tcp knows a handshake exists.
	//
	// THE ALTERNATIVE WAS A SECOND COPY OF Target, and it is the reason this edge
	// is declared rather than avoided. The allowed set compares STRINGS. Two
	// functions joining an address to a port would agree until the day one of them
	// learned something about IPv6 brackets that the other did not, and the
	// failure then is every connection refused on a machine where everything
	// works - while the guard reports a clean sheet, because it checked the other
	// spelling. It is also the shape OBS50 measured from the register's side: a
	// duplicated rule turns the entries aimed at it into SKIP.
	//
	// It does NOT import internal/adapter/dial. The permission rule arrives as a
	// function from the entry point, exactly as it does for L3, so the number of
	// packages knowing about the allowed set does not grow with this one.
	"internal/adapter/handshake": {"internal/adapter/tcp"},
	// A tool hands back the contract's shape and reads JSON through the one
	// reader the tools share (ADR141 point 7). The arrows run from the tool to
	// the two and cannot run back: spec names no tool's code, and jsontext
	// knows no tool exists. A second JSON reader in a tool would be a second
	// answer to "what does a name carried twice mean".
	"internal/tool/jwt": {"internal/tool/spec", "internal/tool/jsontext", "internal/tool/prose"},
	// The server for AI assistants speaks the protocol through its own package,
	// which knows no tool of it and so cannot point back (ADR195).
	"internal/mcp": {"internal/mcp/protocol"},
	// The cert tool reads a certificate by the rules it shares with L4
	// (ADR146) and speaks of time in the words the JWT decoder does - one
	// sentence for "expired 3 days ago" across the tools.
	"internal/tool/cert": {"internal/tool/spec", "internal/tool/certfacts", "internal/tool/derinput",
		"internal/tool/prose"},
	// The CSR decoder reads its input the way the cert tool does and names a
	// key by the same rules (ADR154), so a request and the certificate issued
	// for it are described alike.
	"internal/tool/csr": {"internal/tool/spec", "internal/tool/certfacts", "internal/tool/derinput",
		"internal/tool/prose"},
	// The shared reader of PEM, base64 and DER hands back the contract's
	// refusal and check, and says a count in the tools' words. It walks PEM
	// blocks with the one reader the trust stores are walked with, so a
	// damaged entry hides as little from a tool as from the diagnosis.
	"internal/tool/derinput": {"internal/tool/spec", "internal/tool/certfacts", "internal/tool/prose"},
	// The NO_PROXY tester hands back the contract's shape. The readings it
	// asks stand below its layer, through its door in packageDoors.
	"internal/tool/noproxy": {"internal/tool/spec"},
	// The contract reads the request document and, for the window, the
	// document a tool writes - both through the shared reader, so a name
	// carried twice is refused by the same rule everywhere.
	"internal/tool/spec": {"internal/tool/jsontext"},
}

type layerRule struct {
	location       string
	mayImportBelow []string
	// mayImportRoot allows the module root package. It is a separate flag
	// rather than an entry in mayImportBelow because that list is matched by
	// prefix, and the root package's path is the module path itself - an empty
	// prefix, which would match everything and silence the whole check.
	mayImportRoot bool
}

// describe names a layer in a violation. The module root has no path prefix to
// name it by.
func (r layerRule) describe() string {
	if r.location == "" {
		return "the module root package"
	}
	return r.location
}

// TestARuleNamingAPackageAdmitsThatPackageAndNoNameLikeIt plants a part that
// imports the look it may import and a package whose name merely begins the
// same way, and expects the second alone to be reported.
func TestARuleNamingAPackageAdmitsThatPackageAndNoNameLikeIt(t *testing.T) {
	planted := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "imports_lookalike.go", "internal/gui/parts/planted.go")},
	}
	violations := checkLayerDirection(planted)
	requireViolation(t, violations, "internal/gui/lookalike")
	for _, v := range violations {
		if strings.HasSuffix(v.Detail, "internal/gui/look - that points upwards") {
			t.Errorf("the package the rule names was reported: %s", v.Detail)
		}
	}
}

// TestAPackageDoorAdmitsItsPackageAndNoOther plants the same imports in the
// package a door names, in another package of its layer and in a child of the
// named one, and expects the import through the door reported in the two
// others alone - and the layer's own door to the status vocabulary open in all
// three.
func TestAPackageDoorAdmitsItsPackageAndNoOther(t *testing.T) {
	const door = "internal/core/proxy - that points upwards"
	for _, c := range []struct {
		at       string
		reported bool
	}{
		{"internal/tool/noproxy/planted.go", false},
		{"internal/tool/jwt/planted.go", true},
		{"internal/tool/noproxy/inner/planted.go", true},
	} {
		planted := tree{
			modulePath: "github.com/donislawdev/certdoctor",
			files:      []sourceFile{loadFixture(t, "uses_a_package_door.go", c.at)},
		}
		reported := false
		for _, v := range checkLayerDirection(planted) {
			if strings.HasSuffix(v.Detail, door) {
				reported = true
			} else {
				t.Errorf("%s: an import its layer allows was reported: %s", c.at, v.Detail)
			}
		}
		if reported != c.reported {
			t.Errorf("%s: the import of the readings was reported %v, want %v", c.at, reported, c.reported)
		}
	}
}

// TestLayerImportDirection is the guard for "nothing points upwards".
func TestLayerImportDirection(t *testing.T) {
	tr := mustLoadModule(t)
	requireNoViolations(t, checkLayerDirection(tr), "layer direction")
}

// TestLayerGuardDetectsPlantedViolations is the canary. The tree is small enough
// today that the guard above would pass on an empty rule set, so the scanner is
// proved separately against violations that are known to be there.
func TestLayerGuardDetectsPlantedViolations(t *testing.T) {
	tr := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files: []sourceFile{
			loadFixture(t, "layer_violation.go", "internal/core/status/planted.go"),
			loadFixture(t, "layer_violation.go", "internal/unmapped/planted.go"),
		},
	}
	violations := checkLayerDirection(tr)

	requireViolation(t, violations, "may not import github.com/donislawdev/certdoctor/internal/adapter/render")
	requireViolation(t, violations, `may not import "os/exec"`)
	requireViolation(t, violations, "outside the declared layer map")
}

// TestSidewaysImportsAreReportedUnlessDeclared covers the edge the direction
// rule cannot see: two packages of the same layer importing each other points
// neither up nor down.
func TestSidewaysImportsAreReportedUnlessDeclared(t *testing.T) {
	tr := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "layer_sideways.go", "internal/adapter/probe/planted.go")},
	}
	requireViolation(t, checkLayerDirection(tr),
		"sideways import internal/adapter/probe -> internal/adapter/render")
}

// TestDeclaringASidewaysEdgeSilencesIt proves the exception list is the thing
// doing the silencing. Without this, the test above would still pass if the
// check ignored intraLayerEdges entirely and simply reported every same-layer
// import - and then a declared edge could never be made.
func TestDeclaringASidewaysEdgeSilencesIt(t *testing.T) {
	intraLayerEdges["internal/adapter/probe"] = []string{"internal/adapter/render"}
	defer delete(intraLayerEdges, "internal/adapter/probe")

	tr := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "layer_sideways.go", "internal/adapter/probe/planted.go")},
	}
	requireNoViolations(t, checkLayerDirection(tr), "a declared sideways edge")
}

// TestTheModuleRootPackageMayNotReachIntoTheTree covers the leaf rule. The
// package beside LICENSE exists because embed cannot reach a parent directory,
// and for no other reason - the moment it imports part of the tree it becomes a
// wiring layer that no rule describes and that sits below every other one.
func TestTheModuleRootPackageMayNotReachIntoTheTree(t *testing.T) {
	tr := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "root_reaches_in.go", "license.go")},
	}
	requireViolation(t, checkLayerDirection(tr), "the module root package may not import")
}

// TestOnlyTheEntryPointMayImportTheModuleRootPackage covers the branch that is
// invisible to the prefix test: the root package's import path is the module
// path itself, so without a case of its own it reads as somebody else's library
// and passes every check silently.
func TestOnlyTheEntryPointMayImportTheModuleRootPackage(t *testing.T) {
	forbidden := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "imports_the_module_root.go", "internal/core/status/planted.go")},
	}
	requireViolation(t, checkLayerDirection(forbidden), "may not import the module root package")

	allowed := tree{
		modulePath: "github.com/donislawdev/certdoctor",
		files:      []sourceFile{loadFixture(t, "imports_the_module_root.go", "cmd/certdoctor/planted.go")},
	}
	requireNoViolations(t, checkLayerDirection(allowed), "the entry point importing the module root package")
}

// TestAFileInTheModuleRootIsNotReportedAsUnmapped is the other half of the root
// rule. Without it the rule could be written to cover nothing and the guard
// would look identical from the outside.
func TestAFileInTheModuleRootIsNotReportedAsUnmapped(t *testing.T) {
	tr := mustLoadModule(t)
	seen := false
	for _, sf := range tr.files {
		if !strings.Contains(sf.rel, "/") {
			seen = true
		}
	}
	if !seen {
		t.Fatal("no file sits in the module root, so this test proves nothing about the rule that covers them")
	}
	requireNoViolations(t, checkLayerDirection(tr), "the module root")
}

// checkLayerDirection reports every declared import that crosses a layer
// boundary in the wrong direction, plus every package the layer map does not
// cover.
//
// What it does not see: an upward dependency expressed without an import - a
// build tag, a generated file, or agreement on a string constant. Direction of
// the import graph is what erodes one innocent line at a time, and that is what
// this catches.
func checkLayerDirection(tr tree) []Violation {
	var violations []Violation
	for _, sf := range tr.files {
		rule, ok := ruleFor(sf.rel)
		if !ok {
			violations = append(violations, Violation{
				File:   sf.rel,
				Line:   1,
				Detail: "this package sits outside the declared layer map - add it to layerMap or move the file",
			})
			continue
		}
		violations = append(violations, checkImportsOf(tr, sf, rule)...)
	}
	return sortViolations(violations)
}

// checkImportsOf sorts one file's imports into the three cases that need
// different rules: the module root package, something else of ours, and the
// standard library.
func checkImportsOf(tr tree, sf sourceFile, rule layerRule) []Violation {
	var violations []Violation
	internalPrefix := tr.modulePath + "/"

	for _, imp := range importsOf(sf) {
		// The module root package's import path is the module path itself, with
		// no trailing slash, so the prefix test below cannot see it. Left
		// unhandled it would be mistaken for a third party import and pass
		// every check.
		if imp.path == tr.modulePath {
			if !rule.mayImportRoot {
				violations = append(violations, Violation{
					File: sf.rel,
					Line: imp.line,
					Detail: fmt.Sprintf(
						"%s may not import the module root package - that package carries the embedded licence and the version, and only the entry point wires it in",
						rule.describe()),
				})
			}
			continue
		}
		if inside, isOurs := strings.CutPrefix(imp.path, internalPrefix); isOurs {
			violations = append(violations, checkOurImport(sf, rule, inside, imp)...)
			continue
		}
		if refused, ok := refusedStdlib(sf, rule, imp); ok {
			violations = append(violations, refused)
		}
	}
	return violations
}

// checkOurImport judges one import of another package in this module: sideways,
// downwards, or upwards.
func checkOurImport(sf sourceFile, rule layerRule, inside string, imp declaredImport) []Violation {
	if rule.location == "" {
		return []Violation{{
			File: sf.rel,
			Line: imp.line,
			Detail: fmt.Sprintf(
				"the module root package may not import %s - it carries the embedded licence and nothing else, and a leaf that reaches into the tree is a second wiring layer nobody declared",
				imp.path),
		}}
	}

	fromPackage := path.Dir(sf.rel)
	if strings.HasPrefix(inside, rule.location) {
		if !edgeAllowed(fromPackage, inside) {
			return []Violation{{
				File: sf.rel,
				Line: imp.line,
				Detail: fmt.Sprintf(
					"sideways import %s -> %s inside %s - declare it in intraLayerEdges or do not make it",
					fromPackage, inside, rule.location),
			}}
		}
		return nil
	}
	// With a slash added, so a rule naming one package with its closing slash
	// matches that package and its children and no package whose name merely
	// begins the same way. A rule naming a whole layer matches as before.
	if !hasAnyPrefix(inside+"/", rule.mayImportBelow) && !hasAnyPrefix(inside+"/", packageDoors[fromPackage]) {
		return []Violation{{
			File:   sf.rel,
			Line:   imp.line,
			Detail: fmt.Sprintf("%s may not import %s - that points upwards", rule.describe(), imp.path),
		}}
	}
	return nil
}

// ruleFor returns the most specific rule covering a file.
func ruleFor(rel string) (layerRule, bool) {
	// A file with no directory component sits in the module root. It is matched
	// here rather than by prefix, because the prefix that would match it is the
	// empty one and that matches everything.
	if !strings.Contains(rel, "/") {
		return rootRule, true
	}
	var best layerRule
	found := false
	for _, rule := range layerMap {
		if strings.HasPrefix(rel, rule.location) && len(rule.location) > len(best.location) {
			best, found = rule, true
		}
	}
	return best, found
}

// edgeAllowed reports whether a same-layer import was declared.
func edgeAllowed(fromPackage, toPackage string) bool {
	for _, allowed := range intraLayerEdges[fromPackage] {
		if allowed == toPackage {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
