package render

import (
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

type jsonNameResolution struct {
	Name string `json:"name"`
	View string `json:"view"`
	// Null rather than empty for the system view. An empty string would read as
	// "asked nobody" where the truth is "this system does not say whom".
	Resolver     *string `json:"resolver"`
	QueryType    *string `json:"query_type"`
	ResponseCode *string `json:"response_code"`
	// Null when there was an answer. Exactly one of this and ResponseCode is set
	// for the direct view, which the core refuses to break - ADR30.
	NoAnswer *string `json:"no_answer"`
	// Never null. A view that answered with nothing renders an empty array,
	// which is a statement - the same distinction findings themselves carry.
	Addresses  []string `json:"addresses"`
	DurationMS int64    `json:"duration_ms"`
	// Null on every direct row and on a run holding one lens - ADR37. It is the
	// class of the ONE comparison this layer makes, so it sits on the row that
	// completes it rather than being copied onto each of the others.
	Divergence *string `json:"divergence"`
}

type jsonTCPConnect struct {
	// Address is where the connection went, and is always an address rather than
	// a name - the core refuses a name here, because answering "what does this
	// resolve to" is the previous layer's job.
	Address string `json:"address"`
	Port    int    `json:"port"`
	// Outcome is from a closed list, unlike a DNS response code: this word is one
	// WE choose for what the operating system told us, so an unknown value is a
	// defect here rather than news from a network.
	Outcome    string `json:"outcome"`
	DurationMS int64  `json:"duration_ms"`
}

// jsonTLSHandshake is the fourth body: one row per address, the chain on one of
// them.
//
// ALMOST EVERYTHING HERE IS NULLABLE AND THE PATTERN IS ONE RULE, not a dozen
// decisions. A field is null when nothing established it. Address, port and
// completed are settled even for an attempt that failed, so they are always
// present; everything else was NEGOTIATED, and a version beside a handshake that
// never happened would be a measurement of something that did not occur.
//
// THE CHAIN IS NULL ON EVERY ROW BUT ONE - ADR45 - and that null does not mean
// "this server sent no certificates". It means this row is not the one carrying
// them, and matches_first_address is the field that says whether it presented
// the same leaf. A false there is the only signal this program has for a
// middlebox sitting on one path and not another, which is why it is a finding
// rather than a footnote.
type jsonTLSHandshake struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Completed bool   `json:"completed"`
	// Null when the handshake completed, and the short English reason when it
	// did not. It is a field rather than only a sentence in the summary because a
	// consumer branching on why would otherwise have to parse our prose - the
	// thing this program refuses to do to anybody else's output.
	NotCompleted *string `json:"not_completed"`
	Version      *string `json:"version"`
	// CipherSuite is the IANA number that came off the wire and CipherSuiteName
	// is our rendering of it. BRANCH ON THE NUMBER - inviolable rule 19 in its
	// clearest case. The name is produced by the standard library rather than by
	// a table of ours, so it tracks somebody else's registry instead of claiming
	// to.
	CipherSuite     *uint16 `json:"cipher_suite"`
	CipherSuiteName *string `json:"cipher_suite_name"`
	// ServerName is what WE sent in SNI - ours, not theirs. It says which name
	// the chain below was chosen for, and on a virtual host that is the whole
	// difference between one certificate and another.
	ServerName *string `json:"server_name"`
	// ALPN is null when no protocol was agreed, which is a different fact from a
	// handshake that did not happen - the two are told apart by completed.
	ALPN                       *string `json:"alpn"`
	ClientCertificateRequested *bool   `json:"client_certificate_requested"`
	LeafFingerprintSHA256      *string `json:"leaf_fingerprint_sha256"`
	// ChainComplete is null on a row that carries no chain, because a row with
	// nothing to describe cannot report whether it was complete. It is a
	// STRUCTURAL verdict read from the presented bytes alone and consults no
	// trust store - ADR46, and the line on which the whole L4/L5 split stands.
	ChainComplete       *bool `json:"chain_complete"`
	MatchesFirstAddress *bool `json:"matches_first_address"`
	// NameCovered says whether THIS row's leaf covers the name the run asked
	// for, by subjectAltName - ADR106. Null where no certificate arrived. False
	// also when the name is only in the common name, which RFC 9525 section 2
	// forbids identifying a server by: the layer says WARN rather than FAIL for
	// that case, so branch on the layer's status to tell the two apart.
	NameCovered *bool `json:"name_covered"`
	// Null rather than an empty array on the rows that do not carry it. An empty
	// array would say "this server presented nothing", which is a claim about
	// somebody else's machine; null says this row is not where the chain lives.
	Chain []jsonCertificate `json:"chain"`
}

// jsonCertificate is one certificate exactly as the server presented it.
//
// NOTHING HERE SAYS WHETHER IT IS TRUSTED, and the absence is the contract
// rather than a gap - ADR46. Trust is one answer per runtime and belongs to L5.
// A trusted field here would quietly claim this machine has a single trust
// store, which is the claim the whole product exists to disprove.
type jsonCertificate struct {
	// Subject MAY BE THE EMPTY STRING and that is legal - ADR47. RFC 5280 section
	// 4.1.2.6 requires it when the identity lives only in a critical
	// subjectAltName, so a consumer must read dns_names rather than assume this
	// is always filled in.
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// DNSNames is what a modern client actually matches on. RFC 6125 section
	// 6.4.4: a client MUST NOT match on the common name when a DNS-ID is
	// present. BRANCH ON THIS, not on the subject.
	//
	// Never null. An empty array says the certificate presents no DNS name,
	// which is a fact read off it rather than a question nobody asked.
	DNSNames []string `json:"dns_names"`
	// RFC3339 rather than the Nano the run's own timestamp uses. Certificate
	// validity is issued to the second and a string of trailing zeroes would
	// suggest a precision nobody stated.
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	// FingerprintSHA256 is the evidence inviolable rule 21 requires beside any
	// claim about interception. IT IS NEVER MASKED, under any flag: it is the
	// answer somebody came here for and it names no person, host or network.
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	IsCA              bool   `json:"is_ca"`
}

// tcpConnectOf encodes the connection body.
//
// Every field is present on every row: an address, a port, an outcome and a
// duration are established for each attempt, including the ones that never left
// this machine - where the duration is zero and the contract refuses anything
// else.
func tcpConnectOf(finding report.Finding) *jsonTCPConnect {
	if finding.TCPConnect == nil {
		return nil
	}
	attempt := *finding.TCPConnect
	return &jsonTCPConnect{
		Address:    attempt.Address,
		Port:       attempt.Port,
		Outcome:    attempt.Outcome.String(),
		DurationMS: attempt.DurationMS,
	}
}

// tlsHandshakeOf encodes the handshake body.
//
// THE SHAPE IS ONE RULE APPLIED THROUGHOUT: a field is null when nothing
// established it. An attempt that never completed negotiated nothing, so every
// negotiated field is null and only the address, the port, the flag saying so
// and the reason survive. Filling any of them in would be a measurement of
// something that did not happen - the same rule that keeps a duration off a
// connection which never left this machine.
//
// The chain is carried across rather than aliased, so the document holds its own
// copy of what a layer handed over. The pointers are taken through locals for
// the reason the two bodies above give: a pointer into a loop variable is a
// pointer every row shares.
func tlsHandshakeOf(finding report.Finding) *jsonTLSHandshake {
	if finding.TLSHandshake == nil {
		return nil
	}
	shake := *finding.TLSHandshake
	body := jsonTLSHandshake{
		Address:      shake.Address,
		Port:         shake.Port,
		Completed:    shake.Completed,
		NotCompleted: optional(shake.NotCompleted),
	}
	if shake.MatchesFirstAddress != nil {
		matches := *shake.MatchesFirstAddress
		body.MatchesFirstAddress = &matches
	}
	if shake.NameCovered != nil {
		covered := *shake.NameCovered
		body.NameCovered = &covered
	}
	if !shake.Completed && !shake.ClientCertificateRequested {
		// NOTHING WAS NEGOTIATED, SO NOTHING IS FILLED IN. The core refuses a row
		// that says otherwise, and this is the same refusal expressed as a
		// document: the reader gets nulls rather than zero values that read as
		// measurements.
		//
		// A SERVER THAT REFUSED US FOR WANT OF A CLIENT CERTIFICATE IS THE ONE
		// ROW THAT DID NOT COMPLETE AND IS FILLED IN - ADR161, schema 2.6. Its
		// side arrived before it refused, and client_certificate_requested is
		// what says so.
		return &body
	}

	body.Version = optional(shake.Version)
	body.ServerName = optional(shake.ServerName)
	body.ALPN = optional(shake.ALPN)
	body.LeafFingerprintSHA256 = optional(shake.LeafFingerprintSHA256)
	suite := shake.CipherSuite
	body.CipherSuite = &suite
	body.CipherSuiteName = optional(shake.CipherSuiteName)
	requested := shake.ClientCertificateRequested
	body.ClientCertificateRequested = &requested

	if shake.Chain == nil {
		// This row is not the one carrying the chain, so it has nothing to say
		// about whether that chain was complete either - ADR45.
		return &body
	}
	complete := shake.ChainComplete
	body.ChainComplete = &complete
	body.Chain = make([]jsonCertificate, 0, len(shake.Chain))
	for _, certificate := range shake.Chain {
		body.Chain = append(body.Chain, jsonCertificate{
			Subject:           certificate.Subject,
			Issuer:            certificate.Issuer,
			NotBefore:         certificate.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:          certificate.NotAfter.UTC().Format(time.RFC3339),
			FingerprintSHA256: certificate.FingerprintSHA256,
			// Never nil, so a certificate presenting no name renders [] rather
			// than null - the same distinction findings themselves carry.
			DNSNames: append([]string{}, certificate.DNSNames...),
			IsCA:     certificate.IsCA,
		})
	}
	return &body
}

func nameResolutionOf(finding report.Finding) *jsonNameResolution {
	if finding.NameResolution == nil {
		return nil
	}
	answer := *finding.NameResolution
	body := jsonNameResolution{
		Name: answer.Name,
		View: answer.View.String(),
		// Never nil, so a view that answered with nothing renders [] rather than
		// null. Null here would say "did not look", and this view did.
		Addresses:  append([]string{}, answer.Addresses...),
		DurationMS: answer.DurationMS,
	}
	// Taken through locals so each pointer is to this row's value rather than to
	// the loop's, the same shape the environment body uses one function up.
	if answer.Resolver != "" {
		resolver := answer.Resolver
		body.Resolver = &resolver
	}
	if answer.Divergence != "" {
		divergence := answer.Divergence.String()
		body.Divergence = &divergence
	}
	if answer.QueryType != "" {
		queryType := answer.QueryType
		body.QueryType = &queryType
	}
	if answer.NoAnswer != "" {
		noAnswer := answer.NoAnswer.String()
		body.NoAnswer = &noAnswer
	}
	if answer.ResponseCode != "" {
		code := answer.ResponseCode
		body.ResponseCode = &code
	}
	return &body
}
