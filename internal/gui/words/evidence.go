package words

// The words of a layer's page beyond the report's own sentences: the names
// of the evidence rows under a finding, the fields of a certificate the
// server presented, and the paragraph of the variables nobody set. In a file
// of their own, beside the catalogue's, so the main list stays the size it
// is (tools/size-ceiling.txt).

const (
	// The evidence under a finding's sentence on a layer's page: the names of
	// its rows, and the few words the window puts in a value of its own.
	EvValue                  Key = "evidence.value"
	EvResolver               Key = "evidence.resolver"
	EvAddresses              Key = "evidence.addresses"
	EvTook                   Key = "evidence.took"
	EvMilliseconds           Key = "evidence.ms"
	EvPort                   Key = "evidence.port"
	EvVersion                Key = "evidence.version"
	EvCipher                 Key = "evidence.cipher"
	EvALPN                   Key = "evidence.alpn"
	EvClientCertificate      Key = "evidence.clientcert"
	EvClientCertificateAsked Key = "evidence.clientcert.asked"
	EvSignedBy               Key = "evidence.signedby"
	EvLeaf                   Key = "evidence.leaf"
	EvHeldBy                 Key = "evidence.heldby"
	EvNotHeldBy              Key = "evidence.notheldby"
	EvInspection             Key = "evidence.inspection"
	EvInspectionNamed        Key = "evidence.inspection.named"
	EvNote                   Key = "evidence.note"
	EvProxy                  Key = "evidence.proxy"
	EvReadings               Key = "evidence.readings"
	EvReading                Key = "evidence.reading"
	EvDirect                 Key = "evidence.direct"
	EvViaProxy               Key = "evidence.viaproxy"
	EvSends                  Key = "evidence.sends"
	EvAsked                  Key = "evidence.asked"
	EvEndpoint               Key = "evidence.endpoint"
	EvOffered                Key = "evidence.offered"

	// A certificate a server presented, a card each, in the words the
	// certificate tool uses for the same fields.
	CertTitle            Key = "cert.title"
	CertSubject          Key = "cert.subject"
	CertNames            Key = "cert.names"
	CertIssuer           Key = "cert.issuer"
	CertFrom             Key = "cert.from"
	CertUntil            Key = "cert.until"
	CertFingerprint      Key = "cert.fingerprint"
	CertAuthority        Key = "cert.authority"
	CertAuthorityYes     Key = "cert.authority.yes"
	CertAuthorityNo      Key = "cert.authority.no"
	CertNone             Key = "cert.none"
	CertNoSubject        Key = "cert.nosubject"
	CertNoSubjectNoNames Key = "cert.nosubject.nonames"
	CertClock            Key = "cert.clock"

	// The variables nobody set, one paragraph of names (ADR137).
	NotSetCard Key = "notset.card"
	NotSetLead Key = "notset.lead"
)

var evidence = map[Key]string{
	EvValue:                  "Value",
	EvResolver:               "Resolver",
	EvAddresses:              "Addresses",
	EvTook:                   "Took",
	EvMilliseconds:           "%d ms",
	EvPort:                   "Port",
	EvVersion:                "TLS version",
	EvCipher:                 "Cipher suite",
	EvALPN:                   "Protocol",
	EvClientCertificate:      "Client certificate",
	EvClientCertificateAsked: "The server asked this program for one",
	EvSignedBy:               "Signed by",
	EvLeaf:                   "Server certificate SHA-256",
	EvHeldBy:                 "Held by",
	EvNotHeldBy:              "Not held by",
	EvInspection:             "Inspection product",
	EvInspectionNamed:        "%s, named in the issuer's %s",
	EvNote:                   "Note",
	EvProxy:                  "Proxy",
	EvReadings:               "Exceptions",
	EvReading:                "%s: %s",
	EvDirect:                 "direct",
	EvViaProxy:               "via proxy",
	EvSends:                  "Sends it to",
	EvAsked:                  "Looked up",
	EvEndpoint:               "Proxy",
	EvOffered:                "Sign-in offered",

	CertTitle:            "Certificate %d",
	CertSubject:          "Subject",
	CertNames:            "Host names",
	CertIssuer:           "Issuer",
	CertFrom:             "Valid from",
	CertUntil:            "Valid until",
	CertFingerprint:      "SHA-256",
	CertAuthority:        "Authority",
	CertAuthorityYes:     "yes - may issue certificates",
	CertAuthorityNo:      "no",
	CertNone:             "none",
	CertNoSubject:        "identified by its host names, which RFC 5280 allows",
	CertNoSubjectNoNames: "with no host names either, the certificate does not say what it is for",
	CertClock:            "2006-01-02 15:04:05 UTC",

	NotSetCard: "Not set",
	NotSetLead: "These variables are not set, so the programs that read them use their defaults.",
}
