package report

import (
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/status"
)

// Verdict is the one sentence at the top of the report, the status behind it
// and the code the process ends with.
//
// The exit code is carried here as well as being handed to the operating system
// on purpose. A report saved to a file keeps information the process exit status
// cannot, and a reader comparing two saved reports should not have to remember
// what each run returned.
type Verdict struct {
	Status   status.Status
	Sentence string
	// Layer is the layer the sentence speaks about, or empty when it speaks
	// about none - ADR123, decided by the owner. It is the decisive layer of a
	// failing run, and in a run without a failure the layer of the one "but".
	//
	// IT COMES FROM THE SAME RUNG AS THE SENTENCE, never from a second walk over
	// the rows, because the decisive layer is not the first red row and a second
	// walk would be a second ladder. A program showing the report - the window -
	// opens on this layer instead of rebuilding that ladder from the statuses.
	Layer    layer.ID
	ExitCode exitcode.Code
}

// nothingAssessed is the verdict of a run that could not assess a single layer.
//
// It is settled product text, as is everythingPassed below. The sentences in
// between were arithmetic for the first seven weeks of this program - "Failures
// in 2 of 8 diagnostic layers" - and stayed so on purpose, because a count can
// be proven and a cause cannot until the layers that establish one exist. They
// exist now, and the verdict names the cause the decisive layer established,
// in that layer's own words, with the counts kept behind it so that nothing
// the arithmetic used to say is lost. See causeOf for what "decisive" means.
const nothingAssessed = "Nothing could be assessed yet."

// everythingPassed is the other settled one, because it is the only sentence
// that must never appear over a report containing a failure.
const everythingPassed = "Everything that mattered was assessed and passed."

// everythingAssessedPassed opens every sentence over rows with no failure in
// them. "Assessed" is the load-bearing word: it is true of a run that could
// look at three layers and found all three fine, and it says nothing about the
// five it could not look at, which the tail behind it then counts.
const everythingAssessedPassed = "Everything assessed passed"

// Assess folds the layer results into the verdict.
//
// This function is the product's main promise written down: the sentence at the
// top has to agree with the rows underneath it. A verdict reading "all fine"
// above four failures is the worst mistake this tool can make, because it looks
// like success and the reader stops there.
//
// It is pure and total over any slice of results, and it is recomputed by the
// report validator and compared against what the report carries - so every
// word of the sentence has to come from the rows, never from anything a layer
// knew and did not write down. It is also called AFTER masking, so the words
// it takes from the rows are the words the report is allowed to show.
func Assess(results []LayerResult) Verdict {
	counts := map[status.Status]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	sentence, about := sentenceFor(results, counts)
	return Verdict{
		Status:   worstOf(results),
		Sentence: sentence,
		Layer:    about,
		ExitCode: codeFor(counts, len(results)),
	}
}

// worstOf returns the most severe status among the results.
//
// The empty case is not a formality. status.Worst answers "success" for an empty
// set, which is right for folding a subset into a whole and wrong here: a run
// that produced no rows at all assessed nothing, and reporting that as success
// is exactly the failure this file exists to prevent.
func worstOf(results []LayerResult) status.Status {
	if len(results) == 0 {
		return status.Unknown
	}
	all := make([]status.Status, 0, len(results))
	for _, r := range results {
		s := r.Status
		if !s.Valid() {
			// A STATUS OUTSIDE THE VOCABULARY IS FOLDED AS UNKNOWN INSTEAD OF
			// ENDING THE RUN, AND THE PANIC IT REPLACES WAS IN THE ONE PLACE THAT
			// MUST NOT HAVE ONE. Severity panics on a value outside the four,
			// deliberately - it can only mean a caller invented one - and that
			// promise is untouched here. But Validate calls Assess, and Validate
			// exists to collect EVERY violation in a report it did not build:
			// validateLayerResult records the bad status and carries on, and this
			// fold then ended the process before the rest of the list could be
			// reported. The last line of defence must not be the thing that
			// destroys the evidence, and the bad status is already recorded by
			// the time this runs.
			s = status.Unknown
		}
		all = append(all, s)
	}
	return status.Worst(all...)
}

// codeFor maps the fold onto the frozen exit code table.
//
// A warning on its own keeps the code at success, deliberately: otherwise every
// machine behind a corporate proxy would redden a build whose connection works,
// and the tool would be switched off within a week. The machine-readable report
// carries the warnings for a pipeline that wants to decide differently.
func codeFor(counts map[status.Status]int, total int) exitcode.Code {
	switch {
	case counts[status.Fail] > 0:
		return exitcode.Diagnosis
	case total == 0 || counts[status.Unknown] > 0:
		return exitcode.Inconclusive
	default:
		return exitcode.OK
	}
}

// sentenceFor picks the verdict sentence and the layer it speaks about.
//
// Twelve shapes, in this order:
//
//   - nothing assessed: the settled sentence, because "nothing could be
//     assessed" reads better than "6 of 6 could not be assessed" and says the
//     same thing. A run where only some came back unknown must not use it,
//     because then it would be false.
//   - a failure: the cause the decisive layer established, followed by the
//     tail. When no row can name a cause - which the validator rejects, since
//     every non-passing row must carry a detail - the count of failures stands
//     in, so the function stays total.
//   - no failure, but the proxy this URL goes through wants credentials: said
//     out loud, because this program connects directly and a runtime that
//     goes through the proxy does not.
//   - no failure, but the target was given as an http:// address: said with
//     L4's own line, because nothing about TLS was looked at and the counts
//     behind the sentence would not say so. See targetWithoutTLS.
//   - no failure, but this program's own TLS library ended the handshakes it
//     could not complete: said out loud, because nothing about TLS was judged.
//     See handshakeEndedHere.
//   - no failure, but the connection made for the handshake did not open on
//     an address L3 had reached: said out loud for the same reason. See
//     handshakeNotOpened.
//   - no failure, but the platform's own store could not judge the chain: said
//     out loud too, because every program without a store of its own judges
//     by that one. See platformStoreUndetermined.
//   - no failure, but an address did not answer beside one that connected:
//     said with how long it stayed silent, because a program trying addresses
//     in turn waits that long. See silentAddress.
//   - no failure, but the server asked for a client certificate and completed
//     the handshake without one: said with what it asked for, because it may
//     still turn away a client that has none. See clientCertificateAsked.
//   - no failure, but the server completed a handshake only with a cipher
//     suite programs written in Go leave out: said with the suite, because
//     every one of them is refused there. See olderSuite.
//   - no failure, but a certificate the server sent ends soon and L4 has
//     nothing else to say: said with its end date, because every client gets
//     through today and none will after it. See certificateEnding.
//   - no failure, but a program on this machine checks no certificate at all:
//     said with the setting and its place, because that program connects
//     through a forged server as readily as through this one. See
//     uncheckedProgram.
//   - no failure: the settled success sentence when there is nothing else to
//     say, otherwise "everything assessed passed" and the tail.
//
// THE TAIL IS THE BAN ON SILENCE, KEPT FROM THE ARITHMETIC VERSION. A run with
// a named cause AND layers it could not look at used to be the shape that hid
// the second half: a reader fixes what the sentence names, comes back, and
// finds three more layers that were never assessed. The verdict is the line
// people act on, so the counts of further failures, of warnings and of layers
// not assessed stay on it, after the cause.
//
// THE LAYER IS EMPTY WHEREVER THE SENTENCE NAMES NONE: nothing assessed, the
// success sentences, and a count standing in for a cause - which the rung that
// found a failing row with nothing to quote would otherwise still point at.
func sentenceFor(results []LayerResult, counts map[status.Status]int) (string, layer.ID) {
	total := len(results)
	unknown := counts[status.Unknown]
	idle := idleIn(results)
	switch {
	case total == 0 || unknown == total:
		return nothingAssessed, ""
	case counts[status.Fail] > 0:
		cause, about, named := causeOf(results)
		if !named {
			cause, about = fmt.Sprintf("Failures in %d of %d diagnostic layers.", counts[status.Fail], total), ""
		}
		return cause + tail(counts, idle, total, named), about
	}
	if demand, about, ok := credentialsDemand(results); ok {
		return everythingAssessedPassed + ", but " + demand + tail(counts, idle, total, false), about
	}
	if why, about, ok := targetWithoutTLS(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := handshakeEndedHere(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := handshakeNotOpened(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := platformStoreUndetermined(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := silentAddress(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := clientCertificateAsked(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := olderSuite(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := certificateEnding(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if why, about, ok := uncheckedProgram(results); ok {
		return everythingAssessedPassed + ", but " + why + tail(counts, idle, total, false), about
	}
	if unknown == 0 && counts[status.Warn] == 0 {
		return everythingPassed, ""
	}
	return everythingAssessedPassed + "." + tail(counts, idle, total, false), ""
}

// tail is what follows the cause: the counts the sentence used to consist of.
//
// The failure count is stated only when a cause was named and more than one
// layer failed, because then the sentence names one and the rows hold another
// - and when no cause was named, the count IS the sentence, already printed.
//
// A LAYER THAT HAD NOTHING TO CHECK IS COUNTED APART FROM ONE THAT COULD NOT BE
// ASSESSED - ADR162, decided by the owner on 2026-12-07. Measured on the binary:
// https://127.0.0.1:1 read "4 of 6 diagnostic layers could not be assessed"
// where one layer could not - L2, over automatic discovery - and three had
// nothing in front of them: an address needs no resolving, and nothing
// connected for L4 and L5 to look at. Both kinds are UNKNOWN and both keep the
// exit code at 5 (ADR108), so the count stays whole - the two numbers add up to
// the one this used to print, and each row's own reason decides which one it is
// in. Nothing here claims that one layer's state follows from another's, which
// is the claim ADR99 refused to make.
func tail(counts map[status.Status]int, idle, total int, causeNamed bool) string {
	var b strings.Builder
	if causeNamed && counts[status.Fail] > 1 {
		fmt.Fprintf(&b, " Failures in %d of %d diagnostic layers.", counts[status.Fail], total)
	}
	if counts[status.Warn] > 0 {
		fmt.Fprintf(&b, " Warnings in %d of %d diagnostic layers.", counts[status.Warn], total)
	}
	switch unassessed := counts[status.Unknown] - idle; {
	case unassessed > 0 && idle > 0:
		fmt.Fprintf(&b, " %d of %d diagnostic layers could not be assessed, and %d had nothing to check.", unassessed, total, idle)
	case unassessed > 0:
		fmt.Fprintf(&b, " %d of %d diagnostic layers could not be assessed.", unassessed, total)
	case idle > 0:
		fmt.Fprintf(&b, " %d of %d diagnostic layers had nothing to check.", idle, total)
	}
	return b.String()
}

// idleIn counts the layers that ran and had nothing to check - UNKNOWN with
// that reason and no other. A row is in this count by its own reason alone.
func idleIn(results []LayerResult) int {
	n := 0
	for _, r := range results {
		if r.Status == status.Unknown && r.Reason == status.ReasonNothingToCheck {
			n++
		}
	}
	return n
}

// causeOf names the cause of a failing run, in the words of the layer that
// established it.
//
// THE DECISIVE LAYER IS NOT THE FIRST RED ROW. The layers depend on each other
// downwards - no address means nothing to connect to, no connection means
// nothing to hand shake with - so a failure in name resolution or in reaching
// the address is the cause of everything under it and goes first. Below that
// the order is deliberately NOT the layer order, and the reason was measured on
// the bench on 2026-08-19: a middlebox re-signing traffic presents a chain
// without its issuer, exactly as a server that forgot its intermediate does, so
// on structure alone L4 fails identically for both. What separates them is L5:
// the middlebox's signer is an authority THIS MACHINE holds in some stores and
// not in others, while nobody holds the forgetful server's missing issuer.
// A chain without its issuer that no store here completed is blamed on the
// server, which is scenario S-5 - every row of the trust matrix red, and the
// right answer still "do nothing on this machine". Since ADR114 L4 only warns
// about that chain, so the server is named from the trust rung - issuerWithheld.
//
// A SIGNER NAMED AS AN INSPECTION PRODUCT GOES FIRST, A SPLIT ACROSS STORES
// AFTER L4 - ADR114, decided by the owner. The split used to outrank L4 because
// L4 failed a chain without its issuer, and since that is a warning, every L4
// failure that can stand beside a signer is a leaf that does not cover the
// name: the other two leave L5 no leaf to name a signer of. Importing an
// authority into the stores without it fixes no name, so L4 is the cause. A
// named product still leads, because then the leaf came from the product and
// not from the server the L4 sentence would be about.
//
// Any layer that has no cause of its own here is taken in layer order, in its
// own words, so that a failure a future layer produces is never reported as a
// count alone. L0 does not fail today, and L2 fails since ADR114 when a proxy
// this URL goes through refuses the connection.
//
// EVERY RUNG RETURNS THE LAYER OF THE ROW IT STANDS ON - ADR123. A server that
// withheld its issuer is said in L4's words and decided on the trust rung, so
// the layer is L5: the rung is what ADR123 names, and L4 only warned.
func causeOf(results []LayerResult) (string, layer.ID, bool) {
	if r, ok := failing(results, layer.Resolution); ok {
		cause, named := directly(results, r.Detail)
		return cause, r.ID, named
	}
	if r, ok := failing(results, layer.TCP); ok {
		cause, named := directly(results, r.Detail)
		return cause, r.ID, named
	}
	if r, ok := failing(results, layer.TrustMatrix); ok {
		if a := signingAuthority(r); a != nil && a.SigningAuthority.Inspection != nil {
			return authorityCause(r, *a), r.ID, true
		}
	}
	if r, ok := failing(results, layer.TLS); ok {
		cause, named := directly(results, r.Detail)
		return cause, r.ID, named
	}
	if r, ok := failing(results, layer.TrustMatrix); ok {
		if a := signingAuthority(r); a != nil && a.SigningAuthority.HeldBy == HeldBySomeStores {
			return authorityCause(r, *a), r.ID, true
		}
		if withheld, ok := issuerWithheld(results, r); ok {
			cause, named := directly(results, withheld)
			return cause, r.ID, named
		}
		if timed, ok := sentOutOfTime(results, r); ok {
			return timed, r.ID, true
		}
		cause, named := trustCause(r)
		return cause, r.ID, named
	}
	for _, id := range layer.All {
		if r, ok := failing(results, id); ok {
			cause, named := sentence(r.Detail)
			return cause, r.ID, named
		}
	}
	return "", "", false
}

// directly is the sentence of a layer that measured the direct route, with one
// "but" when a proxy applies to this URL - ADR114 point 2, decided by the owner.
//
// L1, L3 AND L4 GO THE WAY THIS PROGRAM GOES, straight to the target. A name
// only the proxy resolves, or a firewall letting only the proxy out, fails all
// three while a program set to use the proxy gets through - and a top line
// naming the direct route's failure as THE cause sends that reader to fix
// something their program never touches. The measurement stays the cause, and
// stays true; what it does not cover is said beside it. A proxy applies when L2
// put one to the question at all, asked or not - a row per such endpoint.
func directly(results []LayerResult, detail string) (string, bool) {
	if detail == "" {
		return "", false
	}
	for _, r := range results {
		if r.ID != layer.Proxy {
			continue
		}
		for _, f := range r.Findings {
			if f.Kind == FindingProxyChallenge {
				return sentence(detail + ", but that was measured on the direct route, and a proxy applies to this " +
					"URL - a program set to use it goes through the proxy instead")
			}
		}
	}
	return sentence(detail)
}

// issuerWithheld is the verdict over a server that did not send the issuer of
// its leaf when no store assessed here built a path without it - ADR114,
// decided by the owner.
//
// L4 WARNS ABOUT A MISSING ISSUER RATHER THAN FAILING, because the bytes cannot
// tell a missing intermediate from a root the server may leave out, and a
// client holding that root builds a path. What decides is whether any store
// here built one. None did, so the cause is the server, which is scenario S-5:
// every row of the trust matrix red and "do nothing on this machine" still the
// right answer. One that did makes the refusing stores the story, and the rungs
// above and below tell it.
//
// L4'S OWN SENTENCE IS QUOTED, and it is the missing-issuer one by the order
// detailFor keeps in the handshake package: L4 did not fail, or the rung above
// would have spoken, and a layer that did not fail over a chain without its
// issuer reached that sentence before any other. What is added is the count of
// stores, and whose fact it is.
//
// ONLY A STORE THAT FOUND NO ANCHOR BUILT NO PATH. One refusing for a date, a
// revocation answer or a rule built the path first and judged what it built,
// so "none built one" would be untrue beside it - and one refusing for a reason
// it did not give may have built one too. A store that trusts the chain carries
// no failure at all, by the row's contract, so the same test turns it away:
// the signer's row can still say no_stores beside it, when two rows over one
// file judge differently and the one met first is counted.
//
// THE STORES ARE COUNTED THE WAY THE SIGNER'S ROW COUNTS THEM, by the file they
// read - decided by the owner on 2026-10-27. Two rows over one file are one
// store there, and one phrase meaning two numbers on one page is what that
// avoids. The row exists whenever a store was assessed, so its absence means
// nothing was.
func issuerWithheld(results []LayerResult, trust LayerResult) (string, bool) {
	tls, ok := resultOf(results, layer.TLS)
	if !ok || tls.Detail == "" || !carriesIncompleteChain(tls) {
		return "", false
	}
	for _, f := range trust.Findings {
		if f.Kind != FindingTrustStore || f.TrustStore == nil || f.TrustStore.TrustsPresentedChain == nil {
			continue
		}
		if f.TrustStore.TrustFailure != UnknownAuthority {
			return "", false
		}
	}
	held := signingAuthority(trust)
	if held == nil {
		return "", false
	}
	return fmt.Sprintf("%s, and none of the %d store(s) assessed here built one - this is a fact about the server rather than about this machine",
		tls.Detail, len(held.SigningAuthority.RefusingStores)), true
}

// carriesIncompleteChain says whether the row carrying the chain says the issuer
// of its leaf did not arrive.
func carriesIncompleteChain(tls LayerResult) bool {
	carrier := carrierOf(tls)
	return carrier != nil && !carrier.ChainComplete
}

// carrierOf is the L4 row carrying the chain, or nil.
func carrierOf(tls LayerResult) *TLSHandshake {
	for _, f := range tls.Findings {
		if f.Kind == FindingTLSHandshake && f.TLSHandshake != nil && len(f.TLSHandshake.Chain) > 0 {
			return f.TLSHandshake
		}
	}
	return nil
}

// sentOutOfTime is the verdict over stores that all refuse for one date in the
// path, when L4's line names the certificate the server sent besides its leaf
// that is outside its validity - ADR157, decided by the owner.
//
// L4 ONLY WARNS ABOUT SUCH A CERTIFICATE, because a client can build its path
// around it, so the stores decide and the count is theirs. What they cannot say
// is which certificate and since when, and L4's line can: it is quoted after
// the count. A leaf outside its validity never reaches this rung - L4 fails
// over it, and the rung for L4 speaks first.
//
// THE LINE IS RECOGNISED BY THE CLAUSE IT OPENS WITH, rebuilt here from a
// certificate in the chain on the same page by the function L4 wrote it with -
// never by searching the text. The clause is built with the date alone, which
// opens the line whether or not L4 added the time of day after it. A store
// refusing for a date of a certificate the server did not send - an anchor of
// its own past its end - finds no such clause, and the count speaks with the
// reason alone, as it did before.
func sentOutOfTime(results []LayerResult, trust LayerResult) (string, bool) {
	failure, agreed := agreedFailure(trust.Findings)
	count, named := sentence(trust.Detail)
	tls, _ := resultOf(results, layer.TLS)
	carrier := carrierOf(tls)
	if !agreed || !named || carrier == nil || (failure != Expired && failure != NotYetValid) {
		return "", false
	}
	for _, c := range carrier.Chain[1:] {
		opening := SentExpired(c.Subject, c.NotAfter, false)
		if failure == NotYetValid {
			opening = SentNotYetValid(c.Subject, c.NotBefore, false)
		}
		if strings.HasPrefix(tls.Detail, opening) {
			return strings.TrimSuffix(count, ".") + " - " + period(tls.Detail), true
		}
	}
	return "", false
}

// resultOf returns the first result carrying id.
func resultOf(results []LayerResult, id layer.ID) (LayerResult, bool) {
	for _, r := range results {
		if r.ID == id {
			return r, true
		}
	}
	return LayerResult{}, false
}

// failing returns the first result carrying id if that result failed.
func failing(results []LayerResult, id layer.ID) (LayerResult, bool) {
	r, ok := resultOf(results, id)
	return r, ok && r.Status == status.Fail
}

// unknownFor returns the line of the first row of id that could not judge for
// this reason and says so in words, closed as a sentence, with the layer it
// comes from. A row with no words has nothing to quote.
func unknownFor(results []LayerResult, id layer.ID, reason status.Reason) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == id && r.Status == status.Unknown && r.Reason == reason && r.Detail != "" {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}

// tlsWarning returns L4's line when that layer warns with the line ending in
// closing, closed as a sentence. L4 writes the ending and the clauses over its
// warnings recognise it, both from one constant, so neither searches the other's
// text for words.
func tlsWarning(results []LayerResult, closing string) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == layer.TLS && r.Status == status.Warn && strings.HasSuffix(r.Detail, closing) {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}

// credentialsDemand returns the proxy layer's own account of a proxy that
// asked for credentials, when that is the layer's reason for not knowing, and
// that layer. The three "but" clauses return the row they quote, so the layer
// the verdict points at is the one whose words it carries - ADR123.
func credentialsDemand(results []LayerResult) (string, layer.ID, bool) {
	return unknownFor(results, layer.Proxy, status.ReasonCredentialsRequired)
}

// handshakeEndedHere returns L4's own account of handshakes this program's TLS
// library ended itself, when that is the layer's reason for not knowing -
// ADR129, closing OBS211.
//
// MEASURED 2026-11-09 WITH PROBE S30: a chain carrying a certificate with a
// negative serial number. Every other client on the machine completed the
// handshake, and the top line read "None of the 1 address(es) completed a TLS
// handshake" with the exit code of a diagnosis. Without this clause the same run
// would now read "Everything assessed passed" and a count, over a layer that
// assessed nothing about TLS at all.
//
// IN LAYER ORDER, LIKE THE OTHER TWO: after the proxy, before the platform's
// store. Recognised by the reason, which L4 gives to two outcomes only, both a
// handshake this program could not complete where another client may: its own
// library ending it, and a server refusing every offer it can make - ADR159.
func handshakeEndedHere(results []LayerResult) (string, layer.ID, bool) {
	return unknownFor(results, layer.TLS, status.ReasonUndetermined)
}

// handshakeNotOpened returns L4's own account of addresses L3 connected to and
// the connection made for the handshake did not reach.
//
// MEASURED 2026-11-12 ON untrusted-root.badssl.com: L3 connected, the second
// connection did not open, and the top line read "None of the 1 address(es)
// completed a TLS handshake" with the exit code of a diagnosis, about a server
// that had accepted a connection seconds before. With L4 now unknown, the same
// run would otherwise read "Everything assessed passed" over a layer that
// assessed nothing about TLS - handshakeEndedHere's argument, met from the wire.
//
// A RUNG OF ITS OWN BESIDE THAT ONE, NOT A WIDER CONDITION IN IT: the two are
// different facts, and each is recognised by the reason L4 gives it alone -
// transport_error for this, undetermined for that.
//
// A HANDSHAKE THE WIRE ENDED STANDS ON THIS RUNG TOO - OBS263, decided by the
// owner 2026-12-15. L4 gives it the same reason, because it is the same kind of
// fact: the wire, not the server's TLS, and its line carries the same advice.
func handshakeNotOpened(results []LayerResult) (string, layer.ID, bool) {
	return unknownFor(results, layer.TLS, status.ReasonTransportError)
}

// platformStoreUndetermined returns the summary of the first row for the
// platform's own store that could not judge the chain - OBS159, settled by
// ADR105 under a decision the owner delegated.
//
// WHY THIS STORE AND NO OTHER. The platform's store is the one every program
// without a store of its own judges by, so "it could not be assessed" is a fact
// about most of what runs on the machine - and on a machine with nothing
// installed it is THE fact. Measured 2026-10-15 in ubuntu:24.04: the row said
// in as many words that there is no CA bundle and which package installs one,
// while the top line read "Everything assessed passed" and a count. A runtime
// that cannot be assessed for reasons of its own stays in the tail, which
// counts it - and measured 2026-10-19 on the author's Windows machine, those
// were the rows that turned an ordinary run into a warning: curl on schannel,
// which hands the question to this very store. Since ADR108 part 4 those rows
// carry this store's answer instead. The platform's own rows were judged on all
// eight sites asked, so this shape does not fire on an ordinary Windows run.
//
// ONE "BUT", AND THE PROXY'S GOES FIRST, in layer order. A run that has both
// keeps the other in its rows and in the count behind the sentence - the top
// line is the one people act on, and two clauses of this length would bury it.
//
// THE SUMMARY IS QUOTED, NOT THE REASON ALONE, because it names the store and
// Windows has two of them. It is the row's own text, masked before this runs.
func platformStoreUndetermined(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		for _, f := range r.Findings {
			if f.Kind == FindingTrustStore && f.TrustStore != nil && f.TrustStore.Runtime == RuntimeSystemStore &&
				f.TrustStore.TrustsPresentedChain == nil && f.Summary != "" {
				return period(f.Summary), r.ID, true
			}
		}
	}
	return "", "", false
}

// silentAddress returns L3's line when that layer warns - ADR158, decided by the
// owner on 2026-12-01.
//
// L3 WARNS FOR ONE THING ONLY: an address that did not answer at all beside
// one that connected. A program trying addresses one after another waits on it
// for its whole timeout before it moves on, so a run whose every layer passed
// still hangs for some programs, and the top line used to give that a count.
// Recognised by the status, which L3 gives no other outcome - the way the
// clauses above are recognised by their reason.
//
// AFTER THE CLAUSES ABOUT WHAT COULD NOT BE JUDGED, BEFORE clientCertificateAsked,
// olderSuite and certificateEnding: layer order among the warnings, and one "but".
func silentAddress(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		if r.ID == layer.TCP && r.Status == status.Warn && r.Detail != "" {
			return period(r.Detail), r.ID, true
		}
	}
	return "", "", false
}

// certificateEnding returns L4's line over a certificate that is still valid and
// ends soon, when that line is the layer's one warning - ADR157, decided by the
// owner on 2026-12-01.
//
// MEASURED 2026-12-01 ON THE BINARY against a local server presenting a leaf
// ten days from its end: L4 named the certificate and the date, and the top line
// gave a count of warnings - the one warning that comes with a date after which
// every client is refused was left to a number.
//
// AFTER THE OTHER "BUT" CLAUSES BUT ONE. Most of the ones above say something
// could not be judged at all, which "everything assessed passed" would otherwise
// hide, and silentAddress is a warning from a layer before this one. A run with
// any of them keeps this line in its row and in the count of warnings - one
// "but", as platformStoreUndetermined explains. Only uncheckedProgram comes
// after it.
//
// RECOGNISED BY THE CLOSE L4 WRITES IT WITH, EndingClose, and only on a layer
// that warns. L4 says that line only when nothing else on the layer is worth
// saying, so a run whose L4 warns about a name or a chain never reaches it.
func certificateEnding(results []LayerResult) (string, layer.ID, bool) {
	return tlsWarning(results, EndingClose)
}

// uncheckedProgram returns the line of the first trust store row whose program
// checks no certificate at all - ADR169, decided by the owner 2026-12-15.
//
// THE LAST "BUT". Every clause above is about this connection - what could not
// be judged, how an address answered, what the server sent - and this one is
// about a program on this machine, which "everything assessed passed" would
// otherwise leave in a count of warnings. A run with more than one such program
// keeps the others in their rows and in the clause L5's own sentence adds.
//
// THE SUMMARY IS QUOTED, as platformStoreUndetermined quotes one: it names the
// program and the setting, and it is the row's own text, masked before this runs.
func uncheckedProgram(results []LayerResult) (string, layer.ID, bool) {
	for _, r := range results {
		for _, f := range r.Findings {
			if f.Kind == FindingTrustStore && f.TrustStore != nil && f.TrustStore.VerificationOff != nil && f.Summary != "" {
				return period(f.Summary), r.ID, true
			}
		}
	}
	return "", "", false
}

// signingAuthority returns the signing-authority finding of a trust row that
// has a sentence to quote, or nil. causeOf asks it twice, for the two rungs
// written above it.
//
// A NAMED PRODUCT LEADS WHATEVER HOLDS IT, AND THAT WAS ADDED AFTER A
// MEASUREMENT. On the bench with mitmproxy's root deployed nowhere, the signer
// was held by no store, the rung asked only about a split, and the verdict fell
// through to L4 - "a fact about the server rather than about this machine" -
// over a row that named mitmproxy as an inspection product. A named product is
// the most specific cause this program can establish, and inviolable rule 21
// lets the word "intercepted" stand exactly when there is such a name.
func signingAuthority(r LayerResult) *Finding {
	for i := range r.Findings {
		f := r.Findings[i]
		if f.Kind == FindingSigningAuthority && f.SigningAuthority != nil && f.Summary != "" {
			return &r.Findings[i]
		}
	}
	return nil
}

// authorityCause is the verdict over a signer this machine holds in some
// stores and not in others - scenario S-1 and its honest twin S-3/S-6.
//
// The finding's summary is the sentence ADR53 settled, and it already carries
// the interception accusation when the issuer's name is on the list this
// program keeps - so it is quoted, not rewritten. What the verdict adds is the
// half the reader acts on: WHICH runtimes are the ones without the anchor.
// Runtimes, not stores, because a store is named by its path and the top line
// is not the place for four of them - the rows underneath carry every path.
func authorityCause(r LayerResult, authority Finding) string {
	if authority.SigningAuthority.HeldBy != HeldBySomeStores {
		// Nobody holds it, or everybody does: the summary says so in as many
		// words, and a list of every runtime would only repeat it.
		return period(authority.Summary)
	}
	refusing := runtimesWithout(r.Findings)
	if len(refusing) == 0 {
		return period(authority.Summary)
	}
	return period(authority.Summary) + " Without it: " + strings.Join(refusing, ", ") + "."
}

// runtimesWithout lists the runtimes whose store refuses the chain for want of
// an anchor, once each, in row order, with "(k of n)" where a runtime has
// several stores and only some of them refuse.
func runtimesWithout(findings []Finding) []string {
	stores := map[string]int{}
	refusing := map[string]int{}
	order := []string{}
	for _, f := range findings {
		if f.Kind != FindingTrustStore || f.TrustStore == nil || f.TrustStore.Runtime == "" {
			continue
		}
		name := f.TrustStore.Runtime
		if _, seen := stores[name]; !seen {
			order = append(order, name)
		}
		stores[name]++
		if f.TrustStore.TrustsPresentedChain != nil && !*f.TrustStore.TrustsPresentedChain &&
			f.TrustStore.TrustFailure == UnknownAuthority {
			refusing[name]++
		}
	}
	out := []string{}
	for _, name := range order {
		k := refusing[name]
		if k == 0 {
			continue
		}
		if n := stores[name]; k < n {
			out = append(out, fmt.Sprintf("%s (%d of %d)", name, k, n))
			continue
		}
		out = append(out, name)
	}
	return out
}

// trustCause is the verdict over a failing trust matrix whose signer is not a
// local authority split across stores.
//
// A signer nobody here holds gets the settled signing-authority sentence, which
// names the signer. Anything else - a chain the stores hold an anchor for and
// still refuse, expired or not yet valid - gets the layer's own count, and the
// one reason the refusing rows agree on when they agree on exactly one.
func trustCause(r LayerResult) (string, bool) {
	for _, f := range r.Findings {
		if f.Kind == FindingSigningAuthority && f.SigningAuthority != nil &&
			f.SigningAuthority.HeldBy == HeldByNoStores && f.Summary != "" {
			return period(f.Summary), true
		}
	}
	cause, named := sentence(r.Detail)
	if !named {
		return "", false
	}
	if why, agreed := sharedFailure(r.Findings); agreed {
		cause = strings.TrimSuffix(cause, ".") + " - " + why + "."
	}
	return cause, true
}

// sharedFailure returns the meaning of the one trust failure every refusing
// store reports, when there is exactly one and it is not the unknown-authority
// case the signing-authority sentence already covers.
func sharedFailure(findings []Finding) (string, bool) {
	found, agreed := agreedFailure(findings)
	if !agreed || found == UnknownAuthority {
		return "", false
	}
	return found.Meaning(), true
}

// agreedFailure returns the one trust failure every refusing store reports,
// when there is exactly one and it is a declared one.
func agreedFailure(findings []Finding) (TrustFailure, bool) {
	var found TrustFailure
	kinds := 0
	for _, f := range findings {
		if f.Kind != FindingTrustStore || f.TrustStore == nil || f.TrustStore.TrustsPresentedChain == nil ||
			*f.TrustStore.TrustsPresentedChain {
			continue
		}
		if f.TrustStore.TrustFailure != found {
			found = f.TrustStore.TrustFailure
			kinds++
		}
	}
	return found, kinds == 1 && found.Valid()
}

// sentence turns a row's detail - written to follow the row's label, so it
// starts in lower case and ends without a full stop - into a sentence that can
// stand first on the page. An empty detail names nothing.
func sentence(detail string) (string, bool) {
	if detail == "" {
		return "", false
	}
	return period(capitalised(detail)), true
}

// capitalised upper-cases a leading ASCII lower-case letter and touches nothing
// else. Nothing else, because a detail may begin with a name - an issuer, a
// runtime - and a name's own casing is not this function's to change.
func capitalised(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// period closes s as a sentence unless it already is one.
func period(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}
