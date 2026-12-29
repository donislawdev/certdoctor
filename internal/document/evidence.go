package document

// The evidence the report carries beside a finding's sentence, as far as the
// window shows it: what the terminal prints under each row - its value column,
// the chain, who signed it and the notes (internal/adapter/render/terminal.go,
// writeFindings). The trust stores are not here: a finding that carries one is
// a row of the matrix (Store).
//
// EVERY PART IS IN THE DOCUMENT'S OWN TERMS, read and not judged. Where the
// terminal decides something from a field - whether an attempt happened, whether
// a variable goes into the paragraph of names nobody set - the window decides it
// the same way, and a guard holds the two to one answer
// (internal/guard/window_test.go).

// Variable is an environment variable L0 read.
type Variable struct {
	Name string
	// Set is false for a variable that is absent, and true for one set to
	// nothing as well - the difference decides whether some tools proxy at all.
	Set   bool
	Value string
}

// Lookup is what one view of the name answered (L1).
type Lookup struct {
	// Resolver is whom the view asked, or nothing for the system's view, which
	// does not say whom it asks.
	Resolver   string
	Addresses  []string
	DurationMS int64
}

// Connect is one attempt to connect to one address (L3).
type Connect struct {
	Port int
	// Attempted is false when no connection was tried - a rule refused the
	// address, or nothing reached it - so there is no time to show.
	Attempted  bool
	DurationMS int64
}

// Handshake is one TLS handshake with one address (L4).
type Handshake struct {
	// Completed is whether the handshake finished. What follows was
	// negotiated, so it is there only when it did - or when the server asked
	// for a client certificate and refused this program for want of one
	// (ADR161).
	Completed bool
	Version   string
	Cipher    string
	ALPN      string
	// ServerName is the name this program sent, which the chain was chosen
	// for.
	ServerName string
	// ClientCertificate is whether the server asked this program for a
	// certificate of its own.
	ClientCertificate bool
	// Chain is on one handshake of a run and empty on the others (ADR45).
	Chain []Certificate
}

// Certificate is one certificate as the server presented it. Nothing here
// says whether it is trusted - that is one answer per store, in L5 (ADR46).
type Certificate struct {
	// Subject may be empty, which is legal (ADR47).
	Subject string
	Issuer  string
	Names   []string
	// NotBefore and NotAfter are as the document writes them, RFC 3339.
	NotBefore, NotAfter string
	Fingerprint         string
	Authority           bool
}

// Authority is who signed the leaf and which stores hold that signer (L5).
type Authority struct {
	Issuer          string
	LeafFingerprint string
	HeldBy          []string
	NotHeldBy       []string
	// Inspection is the inspection product the issuer names, or nothing - which
	// means not named, never not inspection. By is the part of the issuer that
	// carried the name.
	Inspection, By string
	// Caveat is what the answer does not settle, on every row (inviolable rule
	// 21).
	Caveat string
}

// Proxy is one place this machine keeps proxy settings in, and what it says
// about the target (L2).
type Proxy struct {
	// Selected is the address of the entry that applies, or nothing.
	Selected string
	Readings []Reading
}

// Reading is one program's reading of a list of exceptions: whether the target
// goes past the proxy.
type Reading struct {
	Rule     string
	Bypasses bool
}

// Script is one PAC script and where it sends the target (L2).
type Script struct {
	// Selected is the first thing a client would follow - DIRECT, or a keyword
	// and an endpoint - or nothing.
	Selected string
	// Asked is every name the script sent to a resolver while it decided.
	Asked []string
}

// Challenge is one proxy asked whether it wants to be told who is asking (L2).
type Challenge struct {
	Endpoint string
	// Schemes are the ways it offered, when it was asked.
	Schemes []string
}
