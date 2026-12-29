// Package handshake completes the TLS handshakes layer L4 asks for.
//
// IT IS THE FOURTH PLACE IN THIS PROGRAM THAT REACHES THE NETWORK, and the file
// below is on the dial allowlist for that reason. The list is short on purpose:
// the promise of inviolable rule 16 - this run reaches only what it was pointed
// at - is checkable exactly as long as the number of places that can open a
// socket stays small enough to read.
//
// IT IS ALSO THE ONE PLACE ALLOWED TO SKIP CERTIFICATE VERIFICATION, and that
// has a guard of its own. See the comment on the config below before deciding
// this looks like a defect.
package handshake

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/adapter/tcp"
	core "github.com/donislawdev/certdoctor/internal/core/handshake"
)

// alpn is what this program offers, and it is what a browser offers.
//
// THE RISK IS NAMED RATHER THAN IGNORED. RFC 7301 lets a server abort with
// no_application_protocol when it supports none of the offered protocols, so
// offering these can turn a reachable server into a failed handshake. It is
// still the right list: the question this product answers is "why does my HTTPS
// client fail here", and this is the pair every HTTPS client offers. A server
// that refuses both would refuse their client too, which makes it a finding
// rather than an artefact of our instrument.
var alpn = []string{"h2", "http/1.1"}

// Shake turns the permission rule and crypto/tls into the port L4 declared.
//
// THE RULE IS BORROWED, NEVER COPIED - ADR35. The same dial.Permission the DNS
// dialler and L3 ask, so "may this run reach that address" is decided in one
// place for the whole program. THE SPELLING IS BORROWED TOO: tcp.Target builds
// the string the allowed set was given, so the address checked here and the
// address dialled cannot drift apart. Writing either of them again would be the
// shape OBS50 measured, where a duplicated rule quietly disarmed three existing
// mutation entries by making each of them ambiguous.
//
// A NIL RULE REFUSES EVERYTHING, the same direction every other port in this
// program chose: a forgotten wire must read as a program that cannot reach
// anything, never as one with no restrictions.
func Shake(mayReach func(address string) error) core.Shake {
	return func(ctx context.Context, address string, port int, serverName string) (core.Presented, error) {
		target, err := permitted(mayReach, address, port)
		if err != nil {
			return core.Presented{}, err
		}

		first := attempt(ctx, target, serverName, false)
		if !first.worthAnOlderOffer() {
			return first.shown, first.err
		}
		// THE SAME TARGET, ALREADY PERMITTED, AND ONE MORE CONNECTION TO IT -
		// ADR159. The server refused the first offer before it sent a
		// certificate, so the older offer asks what it does accept.
		return afterOlderOffer(first, attempt(ctx, target, serverName, true))
	}
}

// try is one connection and one handshake on it.
type try struct {
	shown core.Presented
	err   error
	// read says the library had read the server's certificates when the
	// handshake failed - past that point the server had accepted the offer.
	read bool
}

// attempt opens one connection to a permitted target and completes one
// handshake on it, with the first offer or the older one.
func attempt(ctx context.Context, target, serverName string, older bool) try {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		// L3 CONNECTED TO THIS ADDRESS, so this is a second connection failing
		// - core.NotOpened. It is named by the connecting adapter's own mapping,
		// so the two layers say one thing about one kind of event, and by
		// error value rather than by the system's localised text.
		return try{err: core.NotOpened{Words: tcp.Classify(err).Error()}}
	}
	// The connection is closed whatever happens next. Nothing of ours is ever
	// sent over it beyond the handshake itself - the read after a TLS 1.3
	// handshake that asked for a certificate only listens (ADR161).
	defer func() { _ = conn.Close() }()

	return negotiate(ctx, conn, serverName, older)
}

// permitted answers with the string to dial, or with the refusal.
//
// It is separate so that every way of saying no arrives as one sentinel. The
// layer above tells "we were not allowed to try" apart from every network
// failure, and a refusal carrying a network error inside it invites the two to
// be confused.
func permitted(mayReach func(address string) error, address string, port int) (string, error) {
	if mayReach == nil {
		return "", core.ErrRefusedByRule
	}
	target, err := tcp.Target(address, port)
	if err != nil {
		return "", core.ErrRefusedByRule
	}
	if err := mayReach(target); err != nil {
		return "", core.ErrRefusedByRule
	}
	return target, nil
}

// negotiate completes the handshake on an open connection and reports what the
// server presented. older asks for the older offer - ADR159.
func negotiate(ctx context.Context, opened net.Conn, serverName string, older bool) try {
	// request is written by the callback below and read after the handshake
	// returns. The callback runs on the handshake's own call path, in this
	// goroutine, so nothing here is shared between goroutines - the fan-out gives
	// every address its own call and its own closure.
	var request core.ClientCertificate
	// read is set by the library itself once it has read every certificate the
	// server sent and accepted them - the hook below runs only then, after the
	// parse in verifyServerCertificate (go1.27.3). Written and read on this
	// goroutine, like request.
	read := false

	config := &tls.Config{
		// THE NAME IS SENT SEPARATELY FROM THE ADDRESS AND THAT IS THE POINT OF
		// TLS. SNI decides which certificate a virtual host chooses; the address
		// decides where the packets go. Sending the address as the name would ask
		// for a certificate nobody issued, and the failure would look exactly like
		// a misconfigured server.
		ServerName: serverName,

		// THE CERTIFICATE IS NOT VERIFIED HERE, ON PURPOSE, AND THIS IS ADR46.
		// DO NOT "FIX" THIS.
		//
		// With ordinary verification a broken chain aborts the handshake and NOT
		// ONE CERTIFICATE IS LEFT TO SHOW - and the evidence is this product,
		// not a decoration on it. A tool that says "the handshake failed" instead
		// of "the server presented one certificate and did not send its issuer"
		// diagnoses nothing a browser has not already said.
		//
		// WHAT THIS DOES NOT DO: trust anything. L4's verdict is STRUCTURAL and
		// reads only the bytes that arrived. Whether this machine trusts them is
		// one answer per runtime and belongs to L5. Nothing is sent over this
		// connection beyond the handshake, and it is closed as soon as the
		// handshake and the read after it (ADR161) finish.
		//
		// A guard refuses this field in every other file of this program.
		//
		// The linter's note stands on a line of its own so that the field's own
		// line stays as it was: code scanning knows an alert by the text of its
		// line, and the one here is dismissed by design.
		//nolint:gosec // G402: ADR46, the reason is above and verification_test.go holds it to this file
		InsecureSkipVerify: true,

		// PINNED TO WHAT THE LIBRARY DOES TODAY, SO THAT A VERDICT NEVER CHANGES
		// BECAUSE A TOOLCHAIN DID. Leaving this unset takes crypto/tls's own
		// client default, which is TLS 1.2 now and is a number the standard
		// library is free to raise - and the day it does, servers this tool
		// reported on last week would come back as servers that refuse a
		// handshake, with nothing in this repository having changed. That is the
		// same argument the toolchain line in go.mod already carries.
		//
		// A SERVER SPEAKING ONLY TLS 1.0 OR 1.1 - an internal appliance, which
		// is exactly the machine this tool is for - refuses this first offer, and
		// the older offer below is what reaches it - ADR159. This floor
		// stays what a current client sends, so the first answer is the one such
		// a client gets.
		MinVersion: tls.VersionTLS12,

		NextProtos: alpn,

		// The server asking us to authenticate is one of the commonest causes of
		// "works in the browser, fails in the tool", and it is invisible from a
		// browser that already holds a certificate. An empty Certificate means we
		// send none, which is the truth: this program holds no client identity
		// and must never present one. What the request named is kept for the
		// sentence - ADR161.
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			request = askedBy(info.AcceptableCAs)
			return &tls.Certificate{}, nil
		},

		// IT RECORDS AND NEVER REFUSES - this is not verification coming back
		// in through a side door. With InsecureSkipVerify the library hands it
		// no verified chains, and it answers nil whatever arrives. What it says
		// is WHERE a failed handshake stopped: past this point the library had
		// read the server's certificates, so a failure after it is about what
		// the server did next - ADR129.
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { //nolint:gosec // G123: no session cache is set, so nothing resumes, and this hook decides nothing
			read = true
			return nil
		},
	}
	if older {
		widen(config)
	}
	conn := &listening{Conn: opened}
	client := tls.Client(conn, config)

	started := time.Now()
	if err := client.HandshakeContext(ctx); err != nil {
		// A TLS 1.2 SERVER REQUIRING A CERTIFICATE ENDS THE HANDSHAKE HERE -
		// ADR161. It asked, it had sent its certificates, and it closed on us
		// after our empty answer, so what it presented is reported beside the
		// refusal instead of being thrown away with the error.
		state := client.ConnectionState()
		if request.Asked && read && len(state.PeerCertificates) > 0 && closedOnUs(err) {
			request.Refused = true
			return try{shown: presented(state, serverName, request)}
		}
		return try{err: orSilent(failure(err, read), conn.heard, time.Since(started)), read: read}
	}
	state := client.ConnectionState()
	if request.Asked && state.Version == tls.VersionTLS13 {
		// A TLS 1.3 SERVER REFUSES ONLY AFTER OUR SIDE FINISHED - ADR161
		// decision 2, so the same connection is read once more before it closes.
		request.Refused = refusedAfter(ctx, client, time.Since(started))
	}
	return try{shown: presented(state, serverName, request)}
}

// presented carries what the standard library established into our own record.
//
// BOTH NAMES COME FROM THE STANDARD LIBRARY AND NEVER FROM A TABLE OF OURS.
// A hand-kept table of version and cipher names is a claim about somebody else's
// registry that nothing keeps current - the class of mistake inviolable rule 18
// exists for. Both functions return a readable rendering of the raw number when
// they do not recognise it, so an unknown suite is reported as itself rather
// than as a blank.
//
// A SERVER THAT REFUSED US FOR WANT OF A CLIENT CERTIFICATE IS NOT A COMPLETED
// HANDSHAKE, and everything else here is still what it agreed and sent -
// ADR161, decided by the owner.
func presented(state tls.ConnectionState, serverName string, request core.ClientCertificate) core.Presented {
	return core.Presented{
		Older:             olderOf(state),
		Completed:         !request.Refused,
		Version:           tls.VersionName(state.Version),
		CipherSuite:       state.CipherSuite,
		CipherSuiteName:   tls.CipherSuiteName(state.CipherSuite),
		Protocol:          state.NegotiatedProtocol,
		ServerName:        serverName,
		ClientCertificate: request,
		// EXACTLY WHAT THE SERVER SENT, leaf first, and never what a verifier
		// would have built. The gap between those two IS the diagnosis in the
		// commonest real misconfiguration there is.
		Chain: certificates(state.PeerCertificates),
		// THE SAME LEAF THE CHAIN STARTS WITH, asked here because the parsed
		// certificate is here - the core only ever sees the summary.
		Name: nameMatch(state.PeerCertificates, serverName),
	}
}

// failure maps whatever went wrong onto the layer's sentinels.
//
// BY ERROR VALUE, NEVER BY MESSAGE TEXT - inviolable rule 19. The same rule the
// connection adapter one layer down follows, and for the same measured reason: a
// localised system or a reworded error stops matching silently, and the layer
// then reports a wrong diagnosis that looks exactly like a right one.
//
// THE DEFAULT IS "the server would not complete a handshake" rather than any
// sharper claim. An unanticipated failure must not be reported as a timeout,
// because a timeout sends a person to look at their firewall.
//
// THE ONE EXCEPTION IS A FAILURE OUR OWN LIBRARY MADE BEFORE IT HAD READ THE
// SERVER'S CERTIFICATES - ADR129. read says whether it got that far, and
// endedHere whether anything from the other side or the wire is in the error.
func failure(err error, read bool) error {
	if other, is := notTLS(err); is {
		return other
	}
	var timeout net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return core.ErrTimeout
	case errors.As(err, &timeout) && timeout.Timeout():
		return core.ErrTimeout
	case tcp.Reset(err):
		return core.Dropped{Words: tcp.Classify(err).Error()}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return core.Dropped{Words: closedWithoutAlert}
	case !read && endedHere(err):
		return core.EndedHere{Words: boundedTo(err.Error(), wordsLimit)}
	}
	return core.ErrRejected
}

// notTLS says whether a handshake failed because the first thing that came back
// was not TLS at all, and what it looked like - ADR181.
//
// BY THE SHAPE OF THE ERROR, NEVER BY ITS TEXT - inviolable rule 19. crypto/tls
// hands the connection back in RecordHeaderError.Conn for this one case: the
// first record does not look like a TLS handshake (go1.27.5 conn.go,
// readRecordOrCCS). A record that is TLS and wrong - another version than
// agreed, too long, SSLv2 - carries no connection and stays the server failing
// to speak TLS properly.
func notTLS(err error) (core.NotTLS, bool) {
	var header tls.RecordHeaderError
	if !errors.As(err, &header) || header.Conn == nil {
		return core.NotTLS{}, false
	}
	return core.NotTLS{PlainHTTP: likeHTTP(header.RecordHeader)}, true
}

// listening is a connection that remembers whether anything came back over it,
// so that "nothing answered" is said only where nothing did - see orSilent.
//
// READ AND WRITTEN ON ONE GOROUTINE, like the hooks in negotiate: the library
// reads on the goroutine that called the handshake, and the one it starts for
// the deadline only closes the connection.
type listening struct {
	net.Conn
	heard bool
}

func (l *listening) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	if n > 0 {
		l.heard = true
	}
	return n, err
}

// closedWithoutAlert names a connection the other side closed in the middle of
// a handshake - OBS263. A server refusing sends an alert first, and crypto/tls
// reports that as a *net.OpError (go1.27.5 conn.go, readRecordOrCCS), so what
// arrives as io.EOF was the connection ending and nothing more.
const closedWithoutAlert = "the other side closed it"

// endedHere says the error carries nothing that came from the server or from
// the wire, so the library ended the handshake by its own decision.
//
// DECIDED BY THE SHAPE OF THE ERROR, NEVER BY ITS TEXT - inviolable rule 19.
// Read in src/crypto/tls of go1.27.3: an alert the server sent arrives as a
// *net.OpError, and so does an alert the library sends when the server's message
// is malformed or out of order - both a fact about the server. A connection the
// server closed arrives as io.EOF or io.ErrUnexpectedEOF, and a broken record as
// a RecordHeaderError - of those, notTLS has already taken the answers that are
// no TLS at all. What the library refuses for reasons of its own - a certificate
// it cannot read, a version below our floor, a key it will not use - it reports
// with a bare errors.New, and that is the only shape left.
//
// THE DIRECTION OF A MISTAKE IS SAFE. A future library wrapping a server's
// refusal in a new shape turns a FAIL into an UNKNOWN, never into a PASS - and
// the test with a certificate Go cannot read catches the opposite drift.
func endedHere(err error) bool {
	var op *net.OpError
	var header tls.RecordHeaderError
	return !errors.As(err, &op) && !errors.As(err, &header) &&
		!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)
}

// THE READ AFTER A TLS 1.3 HANDSHAKE LIVES HERE, beside the connection it
// reads, because this is the one file of the package on the dial allowlist -
// ADR161, and client.go holds what a request named.

// closedOnUs says an error is the server, or the wire in front of it, ending
// the connection: an alert, a reset, or the connection closed - not a timeout,
// and not something our own library decided.
//
// BY THE SHAPE OF THE ERROR, NEVER BY ITS TEXT - inviolable rule 19, and the
// same shapes endedHere reads (go1.27.4 src/crypto/tls): an alert arrives as a
// *net.OpError, a closed connection as io.EOF or io.ErrUnexpectedEOF. A
// deadline arrives as a *net.OpError too, so it is asked first.
func closedOnUs(err error) bool {
	var timeout net.Error
	var op *net.OpError
	switch {
	case err == nil:
		return false
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return false
	case errors.As(err, &timeout) && timeout.Timeout():
		return false
	}
	return errors.As(err, &op) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// shortestWait is the least time the read after a TLS 1.3 handshake waits -
// ADR161 decision 2. On the loopback in probe S38 the alert came within a
// millisecond, and a window that short would miss a scheduler's pause.
const shortestWait = 250 * time.Millisecond

// refusedAfter reads the connection once after a TLS 1.3 handshake in which
// the server asked for a certificate, and says whether the server refused us -
// ADR161 decision 2.
//
// THE WINDOW IS TWICE THE HANDSHAKE, AT LEAST shortestWait, AND NEVER PAST THE
// ATTEMPT'S OWN DEADLINE. Probe S38 measured the alert one handshake's time
// after the handshake, the time of one round trip, so twice leaves the same
// again for a slow path.
//
// WHAT COUNTS: the server ending the connection is a refusal. Data is not - a
// server speaking HTTP/2 sends its settings unasked (example.com in probe S38)
// - and neither is silence, which is what an optional request gives. Anything
// else our library reports is not held against the server either.
//
// NOTHING OF OURS IS SENT. The read hands crypto/tls the bytes that arrive,
// and the library answers only its own protocol messages: a KeyUpdate asking
// for one gets one (go1.27.4 conn.go, handleKeyUpdate).
func refusedAfter(ctx context.Context, conn net.Conn, took time.Duration) bool {
	deadline := time.Now().Add(max(2*took, shortestWait))
	if limit, set := ctx.Deadline(); set && limit.Before(deadline) {
		deadline = limit
	}
	if conn.SetReadDeadline(deadline) != nil {
		return false
	}
	var discard [512]byte
	_, err := conn.Read(discard[:])
	return closedOnUs(err)
}

// wordsLimit is how much of the library's own words a row may quote.
//
// A CEILING, BECAUSE THE SERVER CHOSE SOME OF THEM. crypto/x509 quotes a field
// it could not parse - a URI from the subjectAltName, for one - and a server
// may send a certificate message of hundreds of kilobytes, so without it one
// row could carry all of that onto the top line of the report.
const wordsLimit = 240

// boundedTo cuts words somebody else chose at limit bytes, on a character
// boundary, and says it did - the library's words at wordsLimit, an authority's
// name at authorityLimit.
func boundedTo(words string, limit int) string {
	if len(words) <= limit {
		return words
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(words[cut]) {
		cut--
	}
	return words[:cut] + "..."
}

// THE OLDER OFFER - ADR159, decided by the owner on 2026-12-01, closing open
// question O10.
//
// THIS IS THE ONE PLACE IN THIS PROGRAM THAT OFFERS TLS 1.0 OR A CIPHER SUITE
// crypto/tls CALLS INSECURE, and a guard keeps it that way (older_test.go in
// internal/guard). It lives in this file because this file is the one on the
// dial allowlist that imports crypto/tls. It is what makes an old server answer at all: a server that
// speaks only TLS 1.0, or only RC4, 3DES or RSA key transport, refuses the
// first offer before it sends a certificate, and the person reading the report
// learns nothing but "the handshake did not complete".
//
// MEASURED 2026-12-01 WITH PROBE S37 (internal_tools/probes/s37_stare_tls):
// tls-v1-0 and tls-v1-1.badssl.com completed at TLS 1.0 and 1.1, rc4, 3des and
// static-rsa.badssl.com with the suite named, and OpenSSL 4.1 agreed with every
// one it could complete. WHAT IT DOES NOT REACH: finite-field Diffie-Hellman and
// NULL suites, which go1.27.4 crypto/tls does not implement at all - those
// servers refuse both offers, and the layer says it cannot tell here whether
// another client would connect.
//
// NOTHING IS TRUSTED OR SENT BECAUSE OF IT. Like the first handshake, this one
// verifies nothing, sends nothing past the handshake and closes the connection.
// No GODEBUG is involved: go1.27 removed tls10server, tls3des and tlsrsakex, and
// the config below is the only switch, for this connection alone.

// widen turns the first offer into the older one: TLS 1.0 as the floor and
// every cipher suite crypto/tls still implements.
func widen(config *tls.Config) {
	// On a line of its own, as in the first offer: code scanning knows the
	// alert it has dismissed here by the text of the line below.
	//nolint:gosec // G402: ADR159, the reason is above and older_test.go holds it to this file
	config.MinVersion = tls.VersionTLS10
	config.CipherSuites = everySuite()
}

// everySuite is every TLS 1.0-1.2 cipher suite crypto/tls implements, the ones
// it calls secure and the ones it calls insecure.
//
// FROM THE LIBRARY'S OWN TWO LISTS, NEVER A LIST OF OURS - inviolable rule 18.
// The order does not matter: crypto/tls offers them in its own preference order,
// so a suite a current client offers is still chosen over an old one.
func everySuite() []uint16 {
	var ids []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(suite.SupportedVersions, tls.VersionTLS12) {
			ids = append(ids, suite.ID)
		}
	}
	return ids
}

// rc4 is the RC4 suites crypto/tls implements, named by the library's own
// constants. RFC 7465 section 2 forbids a client from offering them, which is
// why they fail where the other older suites only warn.
var rc4 = map[uint16]bool{
	tls.TLS_RSA_WITH_RC4_128_SHA:         true,
	tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:   true,
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: true,
}

// olderOf says what a completed handshake needed from the older offer.
//
// READ FROM WHAT WAS AGREED ALONE, NOT FROM WHICH OFFER WAS MADE. The first
// offer can agree neither a version below TLS 1.2 nor a suite on the library's
// insecure list, so it always answers OlderNone - and so does the older offer
// when it agreed terms the first one carried, a server that refused once and
// accepted the same thing a moment later.
func olderOf(state tls.ConnectionState) core.Older {
	switch {
	case state.Version < tls.VersionTLS12:
		return core.OlderVersion
	case rc4[state.CipherSuite]:
		return core.OlderRC4
	case insecure(state.CipherSuite):
		return core.OlderSuite
	}
	return core.OlderNone
}

// insecure says crypto/tls lists the suite as insecure - and so leaves it out
// of what it offers unless a program lists it (go1.27.4 cipher_suites.go,
// disabledCipherSuites holds every one of them).
func insecure(id uint16) bool {
	return slices.ContainsFunc(tls.InsecureCipherSuites(), func(s *tls.CipherSuite) bool { return s.ID == id })
}

// worthAnOlderOffer says the first attempt failed in a way the older offer may
// answer: refused before the server's certificates arrived, by the server or
// by our own library, or dropped before then - a server that closes on a hello
// it does not like, without the alert, looks exactly like that (OBS263). A
// timeout, a connection that did not open, an answer that is not TLS, or a
// failure after the certificates were read is not about what was offered.
func (t try) worthAnOlderOffer() bool {
	var ended core.EndedHere
	var dropped core.Dropped
	return t.err != nil && !t.read &&
		(errors.Is(t.err, core.ErrRejected) || errors.As(t.err, &ended) || errors.As(t.err, &dropped))
}

// afterOlderOffer is the answer once both offers were made.
//
// THE OLDER ATTEMPT SPEAKS WHEN IT GOT AN ANSWER: completed, ended by our own
// library, refused by the server, dropped, or no TLS at all - which the first
// attempt misses when the server's reset overtakes what it wrote. When it got
// none - no time left, or its connection did not open - the first attempt's
// account stands.
//
// "EVERY OFFER REFUSED" NEEDS BOTH OFFERS REFUSED - OBS263. A first offer that
// was dropped was never refused, so a refusal of the older one alone leaves the
// first account standing. And an older offer that was dropped did not say the
// server cannot speak it, so the run is not turned into a failure by a drop:
// before OBS263 that drop counted as a second refusal, and the layer said it
// could not tell.
func afterOlderOffer(first, second try) (core.Presented, error) {
	var ended core.EndedHere
	var dropped core.Dropped
	var other core.NotTLS
	switch {
	case second.err == nil:
		return second.shown, nil
	case errors.As(second.err, &ended), errors.As(second.err, &dropped), errors.As(second.err, &other):
		return core.Presented{}, second.err
	case errors.Is(second.err, core.ErrRejected) && !second.read && !errors.As(first.err, &dropped):
		return core.Presented{}, core.ErrRefusedEveryOffer
	case errors.Is(second.err, core.ErrRejected) && second.read:
		return core.Presented{}, second.err
	}
	return first.shown, first.err
}
