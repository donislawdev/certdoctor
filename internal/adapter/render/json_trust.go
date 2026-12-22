package render

import "github.com/donislawdev/certdoctor/internal/core/report"

// jsonTrustStore is the fifth body: one row per STORE, never per runtime.
//
// A consumer grouping by "runtime" gets a LIST, and that is the contract rather
// than an inconvenience - ADR48. Measured 2026-08-18: six Java stores and two
// curl binaries on one machine, and git reading a different store than the curl
// shipped beside it.
type jsonTrustStore struct {
	Runtime      string `json:"runtime"`
	Instance     string `json:"instance"`
	Variant      string `json:"variant"`
	Architecture string `json:"architecture"`

	StorePath string `json:"store_path"`
	StoreForm string `json:"store_form"`
	Backend   string `json:"backend"`
	// DefersTo names the row whose answer this one carries, and is null for a
	// row that judged a store itself. Two rows over one store are one opinion -
	// a consumer counting stores counts the row named here, not this one.
	DefersTo *jsonStoreRef `json:"defers_to"`
	// TrustAnchorCount is evidence and is never redacted, the same call the
	// fingerprint got in the body above.
	TrustAnchorCount int `json:"trust_anchor_count"`

	// TrustsPresentedChain is null when the store could not be assessed, and
	// NotAssessed carries the reason. THE NULL IS A THIRD STATE, not a false:
	// "does not trust" sends a person to an administrator and "could not be
	// read" sends them to a file permission.
	TrustsPresentedChain *bool   `json:"trusts_presented_chain"`
	NotAssessed          *string `json:"not_assessed"`
	// VerificationOff is null unless this row's program checks no certificate
	// at all, and then names the setting that switched the check off and the
	// file it is set in - ADR169, schema 2.8. Such a row keeps a null verdict
	// and a reason, so a consumer of 2.7 still reads it as a row without one.
	VerificationOff *jsonVerificationOff `json:"verification_off"`

	// SelectedBy is never null. An empty array says nothing on this machine
	// selects this instance by default, which is true of five of the six Java
	// stores measured here - and it is an answer, not an absence.
	SelectedBy []string `json:"selected_by"`

	// TrustFailure says WHICH WAY a store refused, and is null unless one did.
	// Branch on it rather than on the sentence beside it: only unknown_authority
	// is a failure adding a certificate repairs.
	TrustFailure *string `json:"trust_failure"`
	// Fix is the command that would make this store accept this chain, and null
	// is the ordinary answer. A consumer must not read null as "we did not
	// bother" - it means there is nothing honest to say, which on a green matrix
	// is every row.
	Fix *jsonFix `json:"fix"`
}

// jsonVerificationOff is what switched a program's certificate check off.
type jsonVerificationOff struct {
	// Setting is the environment variable or the configuration key, as the
	// program's own documentation spells it.
	Setting string `json:"setting"`
	// File is empty when an environment variable sets it, or when the program
	// could not say which of its files did. It is read off this machine and
	// goes through redaction like store_path.
	File string `json:"file"`
}

// jsonStoreRef points at another trust_store row by the two members that
// identify one.
type jsonStoreRef struct {
	Runtime  string `json:"runtime"`
	Instance string `json:"instance"`
}

// jsonFix is the only object in this document that describes something a person
// EXECUTES, and it is shaped so the uncomfortable half cannot be dropped.
type jsonFix struct {
	// Command carries real paths from this machine - docs/20 rule 6.
	Command string `json:"command"`
	// Placeholders is never null. An empty array means the command is ready to
	// paste; anything in it names a part the person must replace, spelled as it
	// appears in the command. It is a field rather than prose so that a consumer
	// can tell a ready command from a draft without reading English.
	Placeholders []string `json:"placeholders"`
	// RequiresElevation is answered always, and Elevation says why when it is
	// true - docs/20 rule 5 wants that known BEFORE the command runs.
	RequiresElevation bool    `json:"requires_elevation"`
	Elevation         *string `json:"elevation"`
	// Caveat is a limit worth knowing that does not stop the command working,
	// and is null when there is none.
	Caveat *string `json:"caveat"`
}

func trustStoreOf(finding report.Finding) *jsonTrustStore {
	if finding.TrustStore == nil {
		return nil
	}
	store := *finding.TrustStore
	body := jsonTrustStore{
		Runtime:              store.Runtime,
		Instance:             store.Instance,
		Variant:              store.Variant,
		Architecture:         store.Architecture,
		StorePath:            store.StorePath,
		StoreForm:            store.StoreForm.String(),
		Backend:              store.Backend,
		TrustAnchorCount:     store.TrustAnchorCount,
		TrustsPresentedChain: store.TrustsPresentedChain,
		SelectedBy:           store.SelectedBy,
	}
	if store.NotAssessed != "" {
		reason := store.NotAssessed
		body.NotAssessed = &reason
	}
	if off := store.VerificationOff; off != nil {
		body.VerificationOff = &jsonVerificationOff{Setting: off.Setting, File: off.File}
	}
	// An empty list is an answer and a null is not, so a store nothing selects
	// still gets an array - the same distinction dns_names carries in the body
	// above.
	if body.SelectedBy == nil {
		body.SelectedBy = []string{}
	}
	if store.TrustFailure != "" {
		failure := store.TrustFailure.String()
		body.TrustFailure = &failure
	}
	if store.DefersTo != nil {
		body.DefersTo = &jsonStoreRef{Runtime: store.DefersTo.Runtime, Instance: store.DefersTo.Instance}
	}
	body.Fix = fixOf(store.Fix)
	return &body
}

// jsonSigningAuthority is the sixth body: who signed the leaf, and how widely
// the stores on this machine hold that signer. AT MOST ONE PER RUN.
//
// IT IS THE ONE BODY WHOSE VALUE IS A MEASUREMENT PEOPLE WILL WANT TO READ AS AN
// ACCUSATION, so the naming works against that on purpose. Nothing here says
// "intercepted". held_by counts stores, the issuer and the fingerprint are facts
// off the wire, and the summary beside them names both readings.
type jsonSigningAuthority struct {
	// Issuer is the distinguished name of whoever signed the leaf, and it goes
	// through redaction like every other borrowed name.
	Issuer string `json:"issuer"`
	// LeafFingerprintSHA256 is never redacted - it is the evidence inviolable
	// rule 21 requires beside any claim of this sort, and it names nobody.
	LeafFingerprintSHA256 string `json:"leaf_fingerprint_sha256"`
	// HeldBy is one of all_stores, some_stores, no_stores. BRANCH ON THIS rather
	// than on the summary, and read it as the count it is.
	HeldBy string `json:"held_by"`
	// TrustingStores and RefusingStores are never null, and an empty array is an
	// answer - the same shape selected_by and dns_names carry. Only a refusal
	// for an unknown authority appears in the second list: a store that refused
	// because something had expired holds the signer perfectly well and is
	// saying something about a clock instead.
	TrustingStores []string `json:"trusting_stores"`
	RefusingStores []string `json:"refusing_stores"`
	// Caveat is what held_by does NOT settle, and it is present on every row
	// rather than only on the awkward one. IT IS THE HEURISTIC NAMED AS A
	// HEURISTIC that inviolable rule 21 asks for, carried here so that a
	// consumer who never reads the terminal still receives it.
	Caveat string `json:"caveat"`
	// Inspection names a TLS inspection product, or is null. NULL IS THE
	// ORDINARY ANSWER and it means "not named", never "not inspection".
	//
	// BRANCH ON THIS AND ON NOTHING ELSE if you want to alert on interception.
	// Every other field in this body has the same value for a middlebox and for
	// an organisation's own certificate authority - measured, 2026-08-19.
	Inspection *jsonInspection `json:"inspection"`
}

// jsonInspection is the only place in this document where a name may be read as
// an accusation, and it is filled in only from a list carried in this program
// with a source beside every entry.
type jsonInspection struct {
	// Product is the name as this program spells it. IT IS OUR PROSE, not a
	// string off the wire, so it is not redacted and it will not vary with what
	// somebody's certificate happens to say.
	Product string `json:"product"`
	// MatchedAttribute is which part of the issuer's distinguished name carried
	// the name - "CN" or "O". It is evidence: it tells a reader where to look to
	// check this. The value itself is already in issuer and is not repeated.
	MatchedAttribute string `json:"matched_attribute"`
}

func signingAuthorityOf(finding report.Finding) *jsonSigningAuthority {
	if finding.SigningAuthority == nil {
		return nil
	}
	authority := *finding.SigningAuthority
	body := jsonSigningAuthority{
		Issuer:                authority.Issuer,
		LeafFingerprintSHA256: authority.LeafFingerprint,
		HeldBy:                authority.HeldBy.String(),
		TrustingStores:        authority.TrustingStores,
		RefusingStores:        authority.RefusingStores,
		Caveat:                authority.Caveat,
	}
	// The core's contract already refuses a nil list here, so these two lines
	// are belt to that brace: a null in this document would say "nobody looked"
	// where the truth is "nobody is on this side".
	if body.TrustingStores == nil {
		body.TrustingStores = []string{}
	}
	if body.RefusingStores == nil {
		body.RefusingStores = []string{}
	}
	if authority.Inspection != nil {
		body.Inspection = &jsonInspection{
			Product:          authority.Inspection.Product,
			MatchedAttribute: authority.Inspection.MatchedAttribute,
		}
	}
	return &body
}

// fixOf carries a remediation across, and null is the ordinary answer.
func fixOf(fix *report.Fix) *jsonFix {
	if fix == nil {
		return nil
	}
	body := jsonFix{
		Command:           fix.Command,
		Placeholders:      fix.Placeholders,
		RequiresElevation: fix.RequiresElevation,
	}
	// The same distinction selected_by carries: an empty list says there is
	// nothing to fill in, and a null would say nobody worked it out.
	if body.Placeholders == nil {
		body.Placeholders = []string{}
	}
	if fix.Elevation != "" {
		why := fix.Elevation
		body.Elevation = &why
	}
	if fix.Caveat != "" {
		caveat := fix.Caveat
		body.Caveat = &caveat
	}
	return &body
}
