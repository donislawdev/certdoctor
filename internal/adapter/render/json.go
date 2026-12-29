package render

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// SchemaVersion is the version of the machine readable contract.
//
// People keep this output in their repositories for years, so the number is a
// promise: adding a field raises the minor, and removing one, renaming one or
// changing what one means raises the major. A consumer must ignore fields it
// does not know, and that is written in the README rather than assumed.
//
// IT STOOD AT 1.0 THROUGH THREE FIELD ADDITIONS AND STOPPED DOING SO ON
// 2026-08-10 - ADR30. The argument for holding it was that nothing is released
// and nobody consumes it, so counting up before the first user exists is noise
// dressed as diligence. That argument was granted once, in writing, as a ONE-OFF
// - docs/00 section F - and a one-off used a fourth time is not a decision any
// more, it is a habit with a footnote.
//
// So the minor moves with the field that caused it. L1 adds the reason a query
// has no response code, which is the first thing in this document a consumer
// could read as an answer when it is the absence of one.
//
// 1.4 MOVES FOR A VALUE RATHER THAN A FIELD, and that is the precedent ADR39
// set when the seventh reason for UNKNOWN arrived: a consumer branching on a
// closed list has to learn one more case, and the schema itself will not tell
// them - divergence is declared as text rather than as an enumeration, so a
// validator accepts the new class in silence. The version is the only place
// that says it out loud.
//
// 1.5 MOVES FOR SOMETHING SUBTLER AND ARGUABLY WORSE FOR A CONSUMER: no field
// changed, no value was added or removed, and two of them changed WHAT THEY
// MEAN - ADR42. agree_none now covers a run where only one lens answered, and
// one_sided covers a lens that answered without finding an address. Code
// branching on either keeps compiling and starts seeing those values in
// situations it did not before.
//
// WHY MINOR AND NOT MAJOR, since the rule above reserves major for changed
// meaning. That rule is written about FIELDS - a renamed or repurposed key
// breaks a reader outright. Here the document's shape is untouched and the
// closed list is the same seven, so a consumer that ignores what it does not
// know is unaffected and one that branches gets a truer answer in a case where
// the old one was measurably wrong. Nothing is released, which is the reason
// this costs nothing today and will not be true at the first release.
//
// 1.6 IS THE ORDINARY KIND OF MOVE AND THE FIRST ONE TO ADD A WHOLE BODY. L4
// arrives with tls_handshake: a fourth member of the union, a nested array of
// certificates inside it, and nothing removed or renamed anywhere. That is a
// minor by the rule at the top of this comment, read literally.
//
// WHAT A CONSUMER HAS TO KNOW, since a version number alone does not say it.
// The chain is on ONE row per run - ADR45 - and null on the others, which carry
// matches_first_address instead. A reader that expects a chain beside every
// handshake will find nulls and must not read them as "no certificates". The
// two fields are the same fact from opposite ends, and the reason for the shape
// is measured rather than aesthetic: every address of example.com and of
// cloudflare.com presented a byte-identical leaf, so four chains would be four
// times the page for none of the information.
//
// 1.6 ALSO CARRIES dns_names, AND THAT WAS FOLDED IN RATHER THAN COUNTED AS A
// SEVENTH - a decision with a condition, not a shortcut. ADR47 arrived while 1.6
// was still uncommitted, so no document numbered 1.6 has ever existed outside one
// working tree and no consumer could have been handed one without this field. A
// 1.7 would therefore be a version describing a document nobody ever received.
// The rule that says count up protects CONSUMERS, and here there are none.
//
// THE CONDITION EXPIRES THE MOMENT THIS IS COMMITTED: the argument is available
// exactly once, before the version leaves the tree. Anything added afterwards
// raises the minor, whatever anybody thinks about who is reading.
//
// 1.7 IS THE FIRST VERSION THE EXPIRED CONDITION APPLIES TO, and it went up
// without an argument because there is no longer one available. 1.6 left this
// tree in 72ee373, so a consumer holding it exists as far as this rule is
// concerned. 1.7 adds trust_store: a fifth member of the union, one row per
// STORE rather than per runtime - ADR48 - with no removals and no changed
// meanings, which is a MINOR by rule 2 of the contract.
//
// 1.8 ADDS TWO FIELDS TO trust_store AND BOTH ARRIVE WITH THE CODE THAT FILLS
// THEM IN - ADR30, which refuses a field declared ahead of its producer.
// trust_failure says which way a store refused, because only one of the ways is
// repaired by importing anything; fix is the command that would repair it. No
// removals and no changed meanings, so a MINOR by rule 2.
//
// A CONSUMER MUST NOT READ A NULL fix AS "NOBODY BOTHERED". It means there is
// nothing honest to say, which is every row of a green matrix and every row of a
// red one whose redness is the server's doing - measured on the bench 2026-08-19.
//
// 1.9 ADDS signing_authority: a sixth member of the union, at most one per run,
// saying who signed the leaf and how widely the stores here hold that signer -
// ADR53. No removals and no changed meanings, so a MINOR by rule 2.
//
// THE FIELD A CONSUMER WILL WANT TO MISREAD IS held_by, SO IT IS SPELLED OUT
// HERE. It is a COUNT of stores, never a conclusion about anybody's network.
// some_stores says the signer is present on this machine and did not arrive with
// every runtime - which is what TLS inspection looks like, equally what an
// organisation's own certificate authority looks like, and what a public
// authority looks like when some of the stores do not carry it yet. Measured on the bench
// 2026-08-19: a middlebox and an honest internal server produced identical
// values in every field of this body. A consumer turning some_stores into an
// alert titled "interception" is making a claim this document does not make.
//
// 1.10 ADDS signing_authority.inspection: a nullable object naming the TLS
// inspection product whose name appears in the issuer, or null - P6b-K2. No
// removals and no changed meanings, so a MINOR by rule 2.
//
// THIS IS THE FIELD THE PARAGRAPH ABOVE WAS WAITING FOR, and it is the ONLY
// place in this document where an accusation may be read. held_by stays exactly
// what it was: a count. inspection is not derived from it and does not change
// it - a named product appears beside all_stores just as readily as beside
// some_stores, because how widely a machine holds a signer says nothing about
// who that signer is. A consumer wanting to alert on interception branches on
// this being non-null and on nothing else.
//
// IT IS AN OBJECT RATHER THAN A STRING, AND THAT IS A DECISION ABOUT GROWTH.
// This is the finding most likely to gain evidence later - what matched, how
// strongly it is sourced, whether more than one entry matched. Adding a member
// to an object is a MINOR; changing a declared string into an object is not,
// and would break every consumer that had read it. The same shape fix carries,
// for the same reason.
//
// A NULL HERE MEANS "NOT NAMED", NEVER "NOT INSPECTION" - the caveat beside it
// says so in words, and O11 is why the structural test never depended on this
// list in the first place.
//
// 1.11 ADDS AN EIGHTH VALUE TO THE CLOSED reason VOCABULARY: undetermined -
// ADR80, closing OBS90. No field is added or removed and no meaning changes, so
// a MINOR by rule 2 - but a consumer that branches exhaustively on reason now
// has eight cases, which is the whole point of the version being here.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. A run that used to answer
// reason: "access_denied" for L5 now answers reason: "undetermined" whenever
// every store came back unassessed and none of them timed out. Measured
// 2026-09-03 in an alpine container with git and no /etc/gitconfig, which is
// most Linux machines: the old word sent a reader to check file permissions for
// a machine on which nothing had been refused. access_denied is still declared
// and nothing produces it today; the reason that is deliberate is written where
// the word lives, in internal/core/status/reason.go.
// 1.12 ADDS TWO BODIES AT ONCE - proxy_stack and stack_divergence - which is
// L2 arriving. No removals and no changed meanings, so a MINOR by rule 2.
//
// TWO BODIES RATHER THAN ONE IS THE DECISION WORTH KNOWING ABOUT. A class of
// divergence is a sentence about a COMPARISON, so it belongs to no single place
// a machine keeps proxy settings in. L1 could hang its class on the system view
// because two views make an obvious second party; a set of stacks has no such
// party, and hanging it on one row would mean picking one - after which the
// class would disappear with that row. As a kind of its own, its ABSENCE says
// "fewer than two places could be read", which is exactly the rule ADR65 wrote.
//
// THE KEY THAT CARRIES ITS SUBJECT, AND WHY. This document now holds TWO closed
// vocabularies that both contain one_sided, and both are right: name_resolution
// .divergence compares SETS OF ADDRESSES for one name, stack_divergence.class
// compares PLACES a machine keeps proxy settings in. A consumer branching on
// either must read the key it came under and never the value alone.
//
// 1.13 ADDS THE pac_script BODY AND A NINTH reason: limit_exceeded - ADR91,
// which is the slice that fetched and ran a script. A MINOR by rule 2.
//
// THE ROW IS ABOUT THE SCRIPT AND NOT ABOUT THE PLACE THAT NAMED IT, which is
// the same argument as the two bodies above, one level along: two Windows stacks
// routinely hold one AutoConfigURL, so a row per place would fetch one file
// twice, run it twice, and print two answers that a file calling Math.random is
// entitled to make differ. A consumer reading named_by gets both namers on the
// one row instead.
//
// 1.14 ADDS THE proxy_challenge BODY AND A TENTH reason: credentials_required -
// ADR92, which is the slice that asks a proxy whether it wants a login. A MINOR
// by rule 2, and it closes the vocabulary ADR80 named: all ten now have a
// producer except access_denied, whose deliberate absence still lives in
// internal/core/status/reason.go.
//
// THE ROW IS PER ENDPOINT, and only a 407 settles anything. Measured on the
// bench before the code existed: a CONNECT to a port outside SSL_ports comes
// back 403 from a proxy that wants no credentials at all, and an allowed CONNECT
// came back 503 when the origin was unreachable. Anything but 407 leaves the
// verdict untouched and earns a caveat.
//
// 1.15 ADDS ONE MEMBER TO pac_script: asked. A MINOR by rule 2 - no removals, no
// changed meanings, and a consumer that ignores it reads 1.14 documents and 1.15
// documents identically.
//
// IT ARRIVES BECAUSE THE RESOLVER BEHIND A PAC FILE DID. Until this version
// dnsResolve, isResolvable and isInNet had nothing behind them - ADR91 part 1
// left them that way on purpose, because the allowed set is a list of PLACES and
// a resolver is on it, so every query somebody else's file provokes is permitted
// by construction and no guard sees the QUESTIONS. This field is the answer to
// that: the names are printed, so the channel is evidenced rather than invisible.
// Wiring the resolver was made conditional on the field existing.
//
// WHAT A CONSUMER THAT ALREADY SHIPPED SHOULD KNOW. Rows that used to carry a
// caveat saying a script called isInNet with nothing behind it will stop
// carrying it on machines with a resolver, and such a script can now settle a
// verdict where before it never could. A new caveat takes its place when a file
// asks about more distinct names than one evaluation may resolve.
//
// 1.16 ADDS ONE MEMBER TO tls_handshake: name_covered - ADR106, which closed
// OBS162. A MINOR by rule 2 - no removals and no changed meanings.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. Nothing used to ask whether
// the certificate was issued for the name in the URL, so wrong.host.badssl.com
// read "Everything assessed passed". L4 now fails on a name the leaf does not
// cover, so a run that used to end with code 0 or 5 against such a server ends
// with 4 - the right answer, and a different one.
//
// 2.0 IS THE FIRST MAJOR, AND IT IS ONE FOR A REMOVAL - ADR108, decided by the
// owner. layers carries six entries, L0 to L5, where it carried eight. L6 and
// L7 stood in every document as UNKNOWN "not implemented", so no run against a
// healthy target could end with code 0. The rule at the top of this comment
// reserves the major for exactly this: a consumer counting eight entries, or
// filtering on "L6", now reads a different shape rather than one more value.
// Nothing is released, so it costs nothing today. A note of kind
// not_implemented says that diagnosis from inside a container is not built.
//
// 2.1 ADDS ONE MEMBER TO trust_store, defers_to, AND ONE VALUE TO trust_failure,
// no_revocation_info - ADR108 part 4, both decided by the owner. A MINOR by
// rule 2: nothing removed, nothing renamed, no meaning changed.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. curl on Schannel used to
// come back with trusts_presented_chain null on every run. It now carries the
// answer of the row defers_to names - system-store CurrentUser, measured with
// probe S25 - so a consumer counting stores must count that row once, and a
// consumer switching on trust_failure meets a value no store fix repairs.
//
// 2.2 ADDS ONE VALUE TO store_form, builtin - ADR111 part 4, decided by the
// owner. A MINOR by rule 2: nothing removed, nothing renamed, no meaning changed.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. A machine with node on PATH
// now has a node row whose store is the list compiled into that binary, so
// store_path is empty on it as on a system row, and a consumer that read every
// store without a path as the platform's own would count it there wrongly.
//
// 2.3 ADDS ONE VALUE TO trust_failure, nonconforming_certificate - ADR112 part 3,
// decided by the owner. A MINOR by rule 2: nothing removed, nothing renamed, no
// meaning changed. Which certificate and which rule travel in the row's summary,
// not in a key of their own - the owner's decision too.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. A python row of 3.13 or later
// with OpenSSL 3 used to come back with trusts_presented_chain null wherever it
// would have trusted, because OpenSSL's strict rules were not applied. It now
// carries a verdict, and a chain that breaks one of those rules - an
// intermediate without an authority key identifier, one whose basic constraints
// are not critical - is a false with this value, which no store fix repairs.
//
// 2.4 ADDS ONE FIELD, verdict.layer - ADR123, decided by the owner. A MINOR by
// rule 2: nothing removed, nothing renamed, no meaning changed. It names the
// layer the sentence speaks about: the decisive one of a failing run, which is
// not the first red row, and in a run without a failure the layer of the one
// "but". It is null when the sentence names no layer - everything passed,
// nothing could be assessed, or a count stands in for a cause.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. Nothing it reads. One that
// picked the first layer with the verdict's status, to show the reader where
// to look, can take this field instead and stop disagreeing with the sentence.
// The human surfaces carry no such field: they say the layer in the sentence's
// own words, and the field is for a program - the owner's decision.
//
// 2.5 ADDS ONE VALUE, evaluator_failed, to pac_script.outcome - ADR150, decided
// by the owner. A MINOR by rule 2: nothing removed, nothing renamed, no meaning
// changed. A PAC file now runs in a process of its own, so that one line asking
// for more memory than a built-in can be stopped from using ends that process
// instead of the run (OBS199), and the new value says the process running the
// file failed - did not start, or ended before it answered without any limit of
// this run stopping it. Its layer reason is probe_error.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. A run that used to end with
// no document at all - such a file killed the whole process - now writes one,
// with this value or memory_ceiling on the row. A consumer that refused an
// outcome it does not know refuses this one, which is the reason it is a
// version and not a quiet addition.
//
// 2.6 LETS A tls_handshake ROW THAT DID NOT COMPLETE CARRY WHAT THE SERVER SENT
// - ADR161, decided by the owner. A MINOR by rule 2: nothing removed, nothing
// renamed. A server that refused this program for want of a client certificate
// sent its own certificates first, and client_certificate_requested is what
// says a row with completed false is that row and is filled in.
//
// 2.7 ADDS TWO VALUES TO pac_script.named_by, wpad_dhcp AND wpad_dns - D29,
// decided by the owner. A MINOR by rule 2: nothing removed, nothing renamed, no
// meaning changed. On Windows this program now asks where the network's
// automatic configuration script is, the way WinHTTP finds it, and a script
// found that way is fetched like any other - its row says it was found through
// the DHCP lease or by asking DNS for wpad.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. A Windows machine with
// automatic discovery on used to leave L2 UNKNOWN with the words "did not
// perform". It now passes when Windows found no script, and when it found one
// there is a script row more, with one of these values among its namers. A
// consumer that refused a namer it does not know refuses these.
//
// 2.8 ADDS verification_off TO A trust_store ROW - ADR169, decided by the
// owner. A MINOR by rule 2: nothing removed, nothing renamed. It is null unless
// the row's program checks no certificate at all - GIT_SSL_NO_VERIFY, http.
// sslVerify false, NODE_TLS_REJECT_UNAUTHORIZED=0, a pip trusted-host naming the
// target, insecure in curl's configuration file - and then names the setting
// and its file.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. Such a row was already a
// row without a verdict, and still is: trusts_presented_chain is null and
// not_assessed says why. Only node and pip used to say nothing about it. L5
// counts these rows apart and warns where it used to be unknown, so a run whose
// only remark is one of them ends with code 0 rather than 5.
//
// 2.9 ADDS THE program_route BODY - ADR191, decided by the owner. A MINOR by
// rule 2: nothing removed, nothing renamed. L2 has a row for each program on
// PATH that says whether it goes to this target through a proxy, what decides
// it, and - where it goes past a proxy this machine names - the command that
// sends it through that proxy.
//
// WHAT CHANGES FOR A CONSUMER THAT ALREADY SHIPPED. Every finding carries one
// key more, and L2 has more rows. A run whose L2 passed warns now when a program
// goes past a proxy this machine names for the target. The exit code does not
// change: a warning is not a failure (ADR4).
const SchemaVersion = "2.9"

// JSON renders the machine readable report.
//
// Its shape is declared twice on purpose: once as the struct tags below, which
// produce the document, and once as the schema in schema.go, which checks it.
// Two declarations of one contract is normally how drift starts. Here it is the
// point - a rename that only happens in one of them is exactly what the guard
// is for, and a schema derived from the structs would agree with them even when
// both are wrong.
type JSON struct{}

type jsonReport struct {
	// SchemaVersion is first because a consumer has to read it before trying
	// anything else with the document.
	SchemaVersion string      `json:"schema_version"`
	Tool          jsonTool    `json:"tool"`
	Run           jsonRun     `json:"run"`
	Verdict       jsonVerdict `json:"verdict"`
	Layers        []jsonLayer `json:"layers"`
	Notes         []jsonNote  `json:"notes"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonRun struct {
	StartedAt      string       `json:"started_at"`
	DurationMS     int64        `json:"duration_ms"`
	Target         string       `json:"target"`
	PrivilegeLevel string       `json:"privilege_level"`
	Platform       jsonPlatform `json:"platform"`
	Redacted       bool         `json:"redacted"`
	BudgetExceeded bool         `json:"budget_exceeded"`
}

type jsonPlatform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// Container is null rather than false when nothing has established it. A
	// false here would state a measurement nobody took, and the accompanying
	// note says which.
	Container *bool `json:"container"`
}

type jsonVerdict struct {
	Status   string `json:"status"`
	Sentence string `json:"sentence"`
	// Layer is the identifier of the layer the sentence speaks about, and null
	// when it speaks about none - ADR123.
	Layer *string `json:"layer"`
	// ExitCode repeats what the process returns. The redundancy is deliberate:
	// a report saved to a file keeps information the process exit status
	// cannot.
	ExitCode int `json:"exit_code"`
}

type jsonLayer struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Status string  `json:"status"`
	Reason *string `json:"reason"`
	Detail *string `json:"detail"`
	// Findings is null when this layer never looked and an array when it did,
	// including when it looked and found nothing. A consumer counting rows over
	// a null would otherwise read every unwritten layer as a clean bill of
	// health.
	Findings *[]jsonFinding `json:"findings"`
}

// jsonFinding is the envelope every finding shares plus the body of its kind.
//
// The body sits under a key equal to the kind rather than under a fixed "body",
// and the redundancy is deliberate: this document gets pasted into tickets and
// has to be readable without the schema next to it.
type jsonFinding struct {
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
	Source  string `json:"source"`
	// Exactly one of these is set and the rest are null. The key equals the kind,
	// so a reader with the document and no schema can still tell which body they
	// are looking at.
	EnvironmentVariable *jsonEnvironmentVariable `json:"environment_variable"`
	NameResolution      *jsonNameResolution      `json:"name_resolution"`
	TCPConnect          *jsonTCPConnect          `json:"tcp_connect"`
	TLSHandshake        *jsonTLSHandshake        `json:"tls_handshake"`
	TrustStore          *jsonTrustStore          `json:"trust_store"`
	SigningAuthority    *jsonSigningAuthority    `json:"signing_authority"`
	ProxyStack          *jsonProxyStack          `json:"proxy_stack"`
	StackDivergence     *jsonStackDivergence     `json:"stack_divergence"`
	PACScript           *jsonPACScript           `json:"pac_script"`
	ProxyChallenge      *jsonProxyChallenge      `json:"proxy_challenge"`
	ProgramRoute        *jsonProgramRoute        `json:"program_route"`
}

type jsonEnvironmentVariable struct {
	Name string `json:"name"`
	// Value is null when the variable is not set, and an empty string when it is
	// set to nothing. Those are different facts: HTTPS_PROXY= switches proxying
	// off in some tools while an absent HTTPS_PROXY leaves it alone.
	Value              *string `json:"value"`
	Set                bool    `json:"set"`
	CarriedCredentials bool    `json:"carried_credentials"`
}

type jsonNote struct {
	Kind   string  `json:"kind"`
	Layer  *string `json:"layer"`
	Field  *string `json:"field"`
	Reason *string `json:"reason"`
	Detail string  `json:"detail"`
}

// Render writes the whole document, or nothing.
func (JSON) Render(w io.Writer, r report.Report) error {
	document, err := Encode(r)
	if err != nil {
		return err
	}
	_, err = w.Write(document)
	return err
}

// Encode turns a report into the bytes of the machine readable document.
//
// It is separate from Render so that the schema guard can check the document
// without a writer, and so that the caller can hold the finished bytes before
// deciding where they go. Nothing half written ever reaches a destination.
func Encode(r report.Report) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")

	document := documentFor(r)
	// BYTES THAT ARE NOT TEXT ARE SPELLED OUT BEFORE THE ENCODER CAN SWALLOW
	// THEM. encoding/json substitutes U+FFFD for every one of them and returns no
	// error, so a store path or a certificate subject carrying a stray byte came
	// out of --json as a value nobody has - while the terminal, from the same
	// run, printed what was really there. One run, two documents, and the machine
	// readable one was the one inventing.
	//
	// IT WALKS THE DOCUMENT RATHER THAN NAMING FIELDS, and that is the whole
	// reason it is worth its reflection. There are eighty-eight string fields
	// across seventeen structures here; a rule applied field by field is a rule
	// that will be missed by the eighty-ninth, and missing it is SILENT - the
	// value simply comes out wrong. Walking makes a new field covered by
	// existing, and forgetting impossible rather than unlikely.
	decodeSafely(reflect.ValueOf(&document).Elem())

	// HTML escaping is left on. Certificate subjects arrive from the network
	// and this renderer is not the place to decide what is safe to drop into a
	// page - turning it off here would buy slightly prettier output and hand a
	// footgun to whoever embeds the result somewhere else.
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// decodeSafely applies spec.AsText to every string reachable from v.
//
// IT ONLY EVER WALKS THIS PACKAGE'S OWN DOCUMENT TYPES, which is what makes the
// shape below complete rather than optimistic: strings, pointers to them, slices
// of them, and structures containing them. There are no maps, no interfaces
// carrying arbitrary values and no channels in a jsonReport, and a kind arriving
// here that is none of the above is left exactly as it was - the safe direction,
// since the alternative would be a walker quietly rewriting something it does not
// understand.
func decodeSafely(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		// CanSet is false for an unexported field. There are none in this
		// document today; asking is what keeps that from becoming a panic if one
		// ever appears.
		if v.CanSet() {
			if fixed := spec.AsText(v.String()); fixed != v.String() {
				v.SetString(fixed)
			}
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			decodeSafely(v.Elem())
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			decodeSafely(v.Index(i))
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			decodeSafely(v.Field(i))
		}
	}
}

func documentFor(r report.Report) jsonReport {
	return jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{Name: r.Tool.Name, Version: r.Tool.Version},
		Run: jsonRun{
			// RFC3339Nano rather than RFC3339, which resolves to the second. Two
			// runs inside one second carried the same timestamp, so a pair of
			// saved reports could not be put in order - and putting two reports
			// side by side is what --compare exists for.
			StartedAt: r.Run.StartedAt.UTC().Format(time.RFC3339Nano),
			// ROUNDED, AS EVERY PAGE OF THE SAME RUN ROUNDS IT. Milliseconds()
			// alone cuts the fraction off, so a run of 1.6 ms was 1 here and
			// 2ms on the page beside it - two surfaces of one run disagreeing,
			// and a page written again from this document (--from) saying a
			// different number from the page the run wrote.
			DurationMS:     r.Run.Duration.Round(time.Millisecond).Milliseconds(),
			Target:         r.Run.Target,
			PrivilegeLevel: r.Run.PrivilegeLevel.String(),
			Platform: jsonPlatform{
				OS:        r.Run.Platform.OS,
				Arch:      r.Run.Platform.Arch,
				Container: tristate(r.Run.Platform.Container),
			},
			Redacted:       r.Run.Redacted,
			BudgetExceeded: r.Run.BudgetExceeded,
		},
		Verdict: jsonVerdict{
			Status:   Label(r.Verdict.Status),
			Sentence: r.Verdict.Sentence,
			Layer:    optional(r.Verdict.Layer.String()),
			ExitCode: r.Verdict.ExitCode.Int(),
		},
		Layers: layersOf(r),
		Notes:  notesOf(r),
	}
}

func layersOf(r report.Report) []jsonLayer {
	// A non-nil empty slice encodes as [] rather than null. An empty array says
	// "there were none of these", null says "this field was never filled in",
	// and those are different claims.
	rows := make([]jsonLayer, 0, len(r.Layers))
	for _, row := range r.Layers {
		rows = append(rows, jsonLayer{
			ID:       row.ID.String(),
			Name:     row.ID.Name(),
			Status:   Label(row.Status),
			Reason:   optional(row.Reason.String()),
			Detail:   optional(row.Detail),
			Findings: findingsOf(row),
		})
	}
	return rows
}

// findingsOf keeps the difference between a layer that looked and one that did
// not, which is the difference between an empty array and a null.
//
// The pointer is what carries it. Encoding a slice directly would give null for
// both, because a slice of length zero and a nil slice encode the same way
// unless something asks first.
func findingsOf(row report.LayerResult) *[]jsonFinding {
	if row.Findings == nil {
		return nil
	}
	found := make([]jsonFinding, 0, len(row.Findings))
	for _, finding := range row.Findings {
		found = append(found, jsonFinding{
			Kind:                finding.Kind.String(),
			Summary:             finding.Summary,
			Source:              finding.Source.String(),
			EnvironmentVariable: environmentVariableOf(finding),
			NameResolution:      nameResolutionOf(finding),
			TCPConnect:          tcpConnectOf(finding),
			TLSHandshake:        tlsHandshakeOf(finding),
			TrustStore:          trustStoreOf(finding),
			SigningAuthority:    signingAuthorityOf(finding),
			ProxyStack:          proxyStackOf(finding),
			PACScript:           pacScriptOf(finding),
			ProxyChallenge:      proxyChallengeOf(finding),
			ProgramRoute:        programRouteOf(finding),
			StackDivergence:     stackDivergenceOf(finding),
		})
	}
	return &found
}

func environmentVariableOf(finding report.Finding) *jsonEnvironmentVariable {
	if finding.EnvironmentVariable == nil {
		return nil
	}
	variable := *finding.EnvironmentVariable
	body := jsonEnvironmentVariable{
		Name:               variable.Name,
		Set:                variable.Set,
		CarriedCredentials: variable.CarriedCredentials,
	}
	if variable.Set {
		// Taken through a local so that the pointer is to this row's value and
		// not to the loop's, and set even when the value is the empty string -
		// which is the case this null is meant to be told apart from.
		value := variable.Value
		body.Value = &value
	}
	return &body
}

func notesOf(r report.Report) []jsonNote {
	notes := make([]jsonNote, 0, len(r.Notes))
	for _, note := range r.Notes {
		notes = append(notes, jsonNote{
			Kind:   note.Kind.String(),
			Layer:  optional(note.Layer.String()),
			Field:  optional(note.Field),
			Reason: optional(note.Reason.String()),
			Detail: note.Detail,
		})
	}
	return notes
}

// optional turns an empty string into a JSON null, so that "this does not apply
// here" and "this is the empty string" are not the same document.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func tristate(t report.Tristate) *bool {
	switch t {
	case report.DeterminedTrue:
		yes := true
		return &yes
	case report.DeterminedFalse:
		no := false
		return &no
	default:
		return nil
	}
}
