package report

import "fmt"

// THE TRUST STORE ROW, ITS CLOSED LISTS AND THE RULES IT IS CHECKED BY live in a
// file of their own beside finding.go, as every body does - the size
// ratchet (tools/size-ceiling.txt) holds the longest file where it stands.

// TrustStore is one trust store, belonging to one instance of one runtime, and
// what that store makes of the chain L4 saw.
//
// THE UNIT IS THE STORE AND THAT IS THE WHOLE DESIGN - ADR48. Measured on the
// owner's machine 2026-08-18: SIX Java stores (four JDKs plus a JRE 8 in both
// bitnesses) and TWO curl binaries on PATH, one of them shipped beside git - and
// git, from that same install, reads a different store than the curl next to it.
// A shape of one row per runtime would have had to pick one of the six and call
// it "java", which is the single-store claim this product exists to disprove.
//
// NOTHING HERE IS A PATH WE INVENTED. StorePath is read off this machine, because
// the last column of the matrix is worth nothing if the path is a template -
// docs/20 rule 6.
type TrustStore struct {
	// Runtime is the family - "java", "curl", "git". Several instances share it,
	// so it is NOT an identity on its own.
	Runtime string
	// Instance is what tells two stores of one runtime apart, and it is the
	// identity a person reads. Required for the same reason an address is
	// required on a TCP row: a row nobody can attribute is a row nobody can act
	// on.
	Instance string
	// Variant is the kind within the family - "jdk" or "jre" for java - and is
	// empty for a runtime that has no variants. It exists because a fix aimed at
	// the wrong variant edits the wrong file.
	Variant string
	// Architecture tells apart two installs that differ ONLY by "Program Files
	// (x86)". Measured: jre1.8.0_501 exists in both bitnesses, with separate
	// stores and therefore separate answers. x86, x64 or arm64 as the binary's
	// header says, and empty where no header said one of them - ADR114 B15.
	Architecture string

	// StorePath is where this store lives on THIS machine, and is empty only
	// when StoreForm says the store is not a file.
	StorePath string
	// StoreForm says whether the store is a file we can point at or the
	// platform's own. It decides whether StorePath can be empty, so it is
	// checked rather than trusted.
	StoreForm StoreForm
	// Backend is the TLS implementation the runtime chose, where it chooses one
	// - "schannel" or "openssl" - and is empty where it does not. IT DECIDES
	// WHICH STORE APPLIES, so it is load bearing rather than descriptive:
	// measured, git says openssl and reads its own bundle while the curl in the
	// same install is on schannel and asks Windows.
	Backend string
	// DefersTo names the row whose answer this one takes, and is nil for a row
	// that judged a store itself - ADR108 part 4.
	//
	// A RUNTIME THAT ASKS THE PLATFORM IS NOT A SECOND STORE. Measured on the
	// owner's machine 2026-10-20 with probe S25: curl on Schannel trusted a root
	// held in this account's Root store and in no other, so it judges with the
	// engine the system-store row for CurrentUser was judged with. Two rows over
	// one store are one opinion, and the line saying how widely this machine
	// holds a signer counts stores - ADR53.
	DefersTo *StoreRef
	// TrustAnchorCount is how many anchors this store holds. It is evidence, not
	// a verdict, and it is not a secret - it is not redacted, for the same
	// reason a fingerprint is not.
	TrustAnchorCount int
	// UnreadableCount is how many certificates of this store the Go library
	// could not read, beside the anchors it did - ADR128, decided by the owner
	// 2026-11-04. Measured on macOS 27.2: /private/etc/ssl/cert.pem held 128
	// certificates, the Python reading it loaded 128, and Go refused one for its
	// negative serial number. It is set only on a row that trusts, because a
	// refusal beside such a certificate is one this program cannot stand behind,
	// and the row says why it has no verdict instead. A refusal kept beside
	// certificates no path from the chain can reach - ADR136 - counts nothing
	// either: they decided nothing about it.
	//
	// IT IS NOT PART OF THE JSON, as RefusalDetail is not - decided by the owner
	// 2026-11-04. The row's summary carries it to every surface, and adding it to
	// the schema later is a MINOR change.
	UnreadableCount int

	// TrustsPresentedChain is L5's answer and is nil when the store could not be
	// assessed at all. NIL IS A THIRD STATE, not a false: "this store does not
	// trust the chain" and "this store could not be read" send a person to two
	// different places. Same shape as MatchesFirstAddress above.
	TrustsPresentedChain *bool
	// NotAssessed is the short English phrase saying why there is no answer, and
	// is set exactly when TrustsPresentedChain is nil. Silence about a failure is
	// forbidden - inviolable rule 1 - so the two are checked against each other.
	NotAssessed string
	// VerificationOff says this program checks no certificate at all, and what
	// switched the check off - ADR169, decided by the owner 2026-12-15. A
	// program that accepts any certificate connects through a forged server as
	// readily as through the real one, so "it works" says nothing about trust.
	//
	// IT IS A KIND OF THE THIRD STATE, NOT A FOURTH ANSWER. No store decides
	// anything for such a program, so TrustsPresentedChain stays nil and
	// NotAssessed carries the sentence naming the setting and its place - a
	// consumer that reads only those two still meets an honest row. The pages
	// for people mark it as a warning rather than as a row nobody could read.
	VerificationOff *VerificationOff

	// SelectedBy names what points AT this instance - "JAVA_HOME", "PATH". It is
	// never nil and an empty slice is an answer: this store belongs to an
	// instance nothing on this machine selects by default, which is true of five
	// of the six Java stores measured here.
	//
	// IT IS NOT A DETECTION MECHANISM AND MUST NOT BE READ AS ONE - ADR48 part
	// 4. Measured: JAVA_HOME names one of six, PATH names one of two curls.
	SelectedBy []string

	// TrustFailure says WHICH WAY this store refused the chain, and is set
	// exactly when TrustsPresentedChain is a false.
	//
	// A REFUSAL WITH NO REASON IS THE SAME SILENCE NotAssessed EXISTS TO PREVENT,
	// one field over. "The issuer is nobody I have heard of" and "I know this
	// issuer and the certificate expired" send a person to two different places,
	// and only the first is something a trust store can be made to fix.
	TrustFailure TrustFailure
	// RefusalDetail says, in words, WHICH certificate and WHICH rule a refusal
	// was about, where the failure alone does not - ADR112, decided by the owner
	// 2026-10-21. A nonconforming_certificate fills it, because a person fixing one
	// needs to know which rule and which certificate, and so does a list holding
	// no certificate at all. It is set only on a row that refused, and it may be
	// empty on one.
	//
	// IT IS NOT PART OF THE JSON, as PlatformListCloses is not. The row's summary
	// carries it to every surface. It is masked under --redact like a subject in
	// L4, because it names a certificate out of somebody else's chain.
	RefusalDetail string
	// PlatformListCloses says this runtime has a switch of its own that adds the
	// platform's certificates to the list it trusts, that the switch is off here
	// with nothing set that would keep it off, and that with it on this chain
	// would be trusted - ADR111 part 7. Only node fills it today, for
	// NODE_USE_SYSTEM_CA, and only on a row that refused for an unknown authority.
	//
	// IT IS AN INPUT TO THE COMMAND AND NOT PART OF THE JSON - decided by the
	// owner 2026-10-20. The command it selects, and that command's caveat, carry
	// the fact to every surface, so no surface goes without it. Adding it to the
	// schema later is a MINOR change, and taking it out after a release would
	// not be.
	PlatformListCloses bool
	// FileEnd says how the file an appended certificate would land in ends -
	// StorePath, or for node the file NODE_EXTRA_CA_CERTS names - ADR114 B13.
	//
	// A PEM BLOCK HAS TO START A LINE. Appending is a plain concatenation of
	// bytes, so after a file whose last line has no line break the new block's
	// BEGIN line runs on from the old block's END line. Measured 2026-10-27: one
	// certificate without its last line feed, joined with a second, gave Go's
	// encoding/pem and OpenSSL 3.5.9 (storeutl) no certificate at all, where the
	// same two with the line feed gave two. The same day sixteen bundles shipped
	// on the owner's machine all ended with a line feed, so this is a file
	// somebody made or edited by hand.
	//
	// IT IS AN INPUT TO THE COMMAND AND NOT PART OF THE JSON, as
	// PlatformListCloses is not. The sentence a withheld command leaves on the
	// row carries the fact to every surface.
	FileEnd FileEnd
	// SourceFolder is the folder a distribution rebuilds StorePath from, where a
	// copy of a certificate has to stand to survive that rebuild. Only a wsl row
	// carries it - ADR179 - and it is empty where the distribution has none of the
	// folders this program knows.
	//
	// IT IS AN INPUT TO THE COMMAND AND NOT PART OF THE JSON, as FileEnd is not.
	// The command names it on every surface.
	SourceFolder string
	// Anchor is the certificate this store's path through the presented chain
	// ends at - ADR166, decided by the owner 2026-12-14. --save-ca writes it out
	// so that the commands of the stores that refused can name a file that
	// exists.
	//
	// IT IS READ THROUGH TrustedAnchor AND NOWHERE ELSE. The adapter that built
	// the path sets it when the path was built, and a runtime that refuses
	// afterwards - curl's own rules, OpenSSL's strict ones - leaves it standing,
	// so the field alone does not say the store trusts the chain.
	//
	// IT IS AN INPUT TO THE COMMAND AND NOT PART OF THE JSON, as FileEnd is not.
	// The path in a command carries the fact to every surface.
	Anchor *Anchor
	// Fix is the command that would make THIS store accept THIS chain, and is
	// nil whenever there is nothing honest to say.
	//
	// NIL IS THE COMMON CASE AND THAT IS DELIBERATE. Measured on the bench
	// 2026-08-19: a server that withheld its intermediate turned every trust row
	// red, and not one of them had a fix - the fault was the server's, and a
	// command here would have sent somebody to edit a store that was fine. The
	// conditions that have to hold together before this is filled in live in one
	// file, which is what the remediation guard defends.
	Fix *Fix
}

// VerificationOff is the setting that switched a program's certificate check
// off, and where it is set.
type VerificationOff struct {
	// Setting is the name a person looks for: the environment variable, or the
	// key of a configuration file as the program's own documentation spells it.
	Setting string
	// File is the configuration file that sets it, read off this machine. It is
	// empty when an environment variable sets it, and when the program's own
	// code could not say which of its files did - the row's sentence says which.
	File string
}

// uncheckedBreach refuses a row that says its program checks no certificate
// and says something else beside it.
//
// SUCH A ROW HAS NO STORE'S ANSWER AND NOTHING TO REPAIR. A verdict on the chain
// beside it would be a store judging a check the program skips, and a command
// would send somebody to add a certificate the program never looks at. The
// platform's own store is a store and not a program, so it never carries one.
func (t *TrustStore) uncheckedBreach() string {
	if t.VerificationOff == nil {
		return ""
	}
	switch {
	case t.VerificationOff.Setting == "":
		return "says certificate checking is switched off without naming the setting that does it"
	case t.TrustsPresentedChain != nil:
		return "says its program checks no certificate and also gives a store's answer on the presented chain"
	case t.Fix != nil:
		return "carries a command for a program that checks no certificate, which no store change would reach"
	case t.DefersTo != nil:
		return "takes another row's answer for a program that checks no certificate"
	case t.Runtime == RuntimeSystemStore:
		return "is the platform's own store and says it checks no certificate, which only a program can say"
	}
	return ""
}

// TrustFailure is the way a store refused a chain, or the way a runtime judging
// by a store refused it when the store did not.
//
// The list is closed and has a registry, like every other closed list here. It
// exists because the answer decides whether a fix is even possible: only an
// unknown authority is something adding a certificate can repair.
type TrustFailure string

const (
	// UnknownAuthority - the store holds nothing that signed what arrived. THE
	// ONLY FAILURE A TRUST STORE FIX ADDRESSES.
	UnknownAuthority TrustFailure = "unknown_authority"
	// Expired - a certificate in the path is past its validity. Importing a
	// certificate does not move a clock.
	Expired TrustFailure = "expired"
	// NotYetValid - a certificate in the path starts later than now, which is
	// usually a wrong clock at one of the two ends.
	NotYetValid TrustFailure = "not_yet_valid"
	// OtherFailure - the path could not be built for a reason this program does
	// not classify. It is an honest answer and it is NOT a licence to guess a
	// fix.
	OtherFailure TrustFailure = "other"
	// NoRevocationInfo - the store accepts the chain and the runtime still
	// refuses it, because the server's certificate names nowhere to check its
	// revocation and this runtime refuses what it cannot check. Measured
	// 2026-10-20 with probe S25: both curl builds on the owner's machine, on
	// Schannel, failed with CRYPT_E_NO_REVOCATION_CHECK on such a leaf and
	// connected to the same server once the leaf named a revocation list.
	// Importing a certificate does not repair it.
	NoRevocationInfo TrustFailure = "no_revocation_info"
	// NonconformingCertificate - the store holds the signer and the runtime still
	// refuses, because a certificate in the chain breaks a rule OpenSSL checks
	// under X509_V_FLAG_X509_STRICT - ADR112 part 3. Measured with probe S28 on
	// 2026-10-21: Python 3.13 and later refused an intermediate without an
	// authority key identifier, and one whose basic constraints were not marked
	// critical, in every environment measured. Importing a certificate does not
	// repair it - the certificate has to be issued again.
	//
	// pnpm 12 HAS SUCH A RULE OF ITS OWN - ADR177, decided by the owner
	// 2026-12-21: a server's certificate that says it is an authority is refused
	// whatever the store holds. RefusalDetail names the rule either way.
	NonconformingCertificate TrustFailure = "nonconforming_certificate"
)

var trustFailureMeanings = map[TrustFailure]string{
	UnknownAuthority:         "the store holds no certificate that signed what the server sent",
	Expired:                  "a certificate in the path is past its validity",
	NotYetValid:              "a certificate in the path is not valid yet",
	OtherFailure:             "the path could not be built, for a reason this program does not classify",
	NoRevocationInfo:         "the server's certificate names nowhere to check whether it was revoked, and this runtime refuses what it cannot check",
	NonconformingCertificate: "a certificate in the chain breaks a rule this runtime checks beside the signatures",
}

// StoreRef points at another row of the trust matrix by the two fields that
// identify a row.
type StoreRef struct {
	Runtime  string
	Instance string
}

// Valid reports whether the failure is one this program declared.
func (f TrustFailure) Valid() bool {
	_, ok := trustFailureMeanings[f]
	return ok
}

// Meaning returns the declared meaning, for a surface that wants to explain it.
func (f TrustFailure) Meaning() string { return trustFailureMeanings[f] }

// String makes TrustFailure printable without a conversion at every call site.
func (f TrustFailure) String() string { return string(f) }

// StoreForm says what sort of thing the store is.
//
// The list is closed and has a registry, like every other closed list here: a
// value outside it is a defect in OUR translation, not news from a machine.
type StoreForm string

const (
	// StoreFile - a file this program can name and a person can edit.
	StoreFile StoreForm = "file"
	// StoreSystem - the platform's own store, which has no path to hand out.
	StoreSystem StoreForm = "system"
	// StoreBuiltin - a list compiled into the program itself - ADR111 part 4,
	// decided by the owner 2026-10-20. Node's own copy of Mozilla's list is the
	// first: it lives in the binary, so there is no file to name, and the
	// platform's store is not what it is either.
	StoreBuiltin StoreForm = "builtin"
)

var storeFormMeanings = map[StoreForm]string{
	StoreFile:    "a file on this machine that holds the anchors",
	StoreSystem:  "the platform's own store, which has no path to point at",
	StoreBuiltin: "a list compiled into the program, which has no path to point at",
}

// FileEnd says how the file a command would append a certificate to ends -
// ADR114 B13, decided by the owner. It is a fact for the command, not part of
// the JSON.
//
// THE ZERO VALUE IS "NOBODY LOOKED", AND IT GETS NO COMMAND. A probe that never
// read the end of its file is a probe that cannot vouch for the append, so a
// probe forgetting this field costs a command rather than handing out one that
// breaks a store.
type FileEnd int

const (
	// FileEndUnseen - the end of the file was not read, or could not be.
	FileEndUnseen FileEnd = iota
	// FileEndLineBreak - the file is empty or its last byte is a line feed, so
	// what is appended starts a line of its own.
	FileEndLineBreak
	// FileEndMidLine - the last byte is anything else, so what is appended
	// continues the file's last line.
	FileEndMidLine
)

// RuntimeSystemStore is the runtime a row carries when it answers for the
// platform's OWN store rather than for a program that reads one - ADR103.
//
// IT IS DECLARED HERE, IN THE CONTRACT, BECAUSE THE CONTRACT HAS TO KNOW IT. A
// remediation command on a store that is not a file is refused for every other
// runtime - a file-shaped command aimed at Schannel is the measured trap that
// does nothing - and allowed for this one, whose command names the store by the
// platform's own constant rather than by a path. The probe that writes the rows
// and the generator that writes the command read the same constant, so the
// three places cannot disagree about which runtime the exception is for.
const RuntimeSystemStore = "system-store"

// RuntimeWSL is the runtime of a row judging the store of one Linux distribution
// in WSL, asked from Windows - ADR179, decided by the owner 2026-12-22. Its
// instance is the distribution's name. It is a runtime of its own and not a
// platform store: a distribution keeps a bundle beside the Windows stores and
// takes nothing from them, no other row defers to it, and the path it names is
// inside the distribution.
const RuntimeWSL = "wsl"

// RuntimeNode is the runtime of a row judging the list compiled into a node
// binary - ADR111. It is declared here for the same reason as the one above:
// its commands name the variable Node reads, or the file that variable names,
// and never the list itself, so the file rule makes an exception for it, and
// the probe and the generator read the same constant.
const RuntimeNode = "node"

// RuntimePython is the runtime of a row judging what one Python interpreter's
// ssl module trusts - ADR112. It is declared here for the same reason as the two
// above: on Windows that list is read from the platform's stores, so its command
// names the store this account owns rather than a file, and the file rule makes
// an exception for it that the probe and the generator read in one place.
const RuntimePython = "python"

// RuntimeOpenSSL is the runtime of a row judging what one openssl on PATH trusts -
// ADR192. It is declared here because its command depends on what the probe found
// it reading: the file its list is in, or only a directory no command appends to.
const RuntimeOpenSSL = "openssl"

// RuntimePip is the runtime of a row judging what one interpreter's pip trusts -
// ADR112 part 5. Its rows come from the python probe, which asks each interpreter
// once, so pip is a second answer from the same process. It is declared here
// because its command depends on the variant below, which the probe writes and
// the generator reads.
const RuntimePip = "pip"

// RuntimeNpm is the runtime of a row judging what one npm on PATH trusts. Its
// rows come from the node probe, because npm runs inside node and, without a
// list of its own, trusts what that node trusts - so such a row takes the
// answer of the node row it runs with, and the contract allows that one pointer
// besides the platform's own store.
const RuntimeNpm = "npm"

// RuntimeYarn and RuntimePnpm are the runtimes of the rows judging what one yarn
// and one pnpm on PATH trust - ADR177, decided by the owner 2026-12-21. The node
// probe writes them too, and they stand where an npm row does, except that pnpm
// 12 is a program of its own: its row points at the platform's store.
const (
	RuntimeYarn = "yarn"
	RuntimePnpm = "pnpm"
)

// RunsOnNode says a runtime is one of the package managers that run inside node
// and, given no list of their own, trust what that node does. Their rows are the
// only ones that may point at a node's.
func RunsOnNode(runtime string) bool {
	return runtime == RuntimeNpm || runtime == RuntimeYarn || runtime == RuntimePnpm
}

// The runtimes of the rows judging what one Azure CLI, one Google Cloud CLI, one
// Conda and one AWS CLI on PATH trust - ADR183, the names decided by the owner
// 2026-12-23. Each of them carries a Python and a list of authorities of its own,
// so none of them is answered by the python row.
const (
	RuntimeAzureCLI = "azure-cli"
	RuntimeGcloud   = "gcloud"
	RuntimeConda    = "conda"
	RuntimeAWSCLI   = "aws-cli"
)

// CondaTruststore is the variant of a conda row whose ssl_verify is set to
// truststore: conda asks the platform with its own list beside it. The word is
// the one a pip row has for the same thing, and without it the setting in
// SelectedBy would read as the name of the file the row judged - ADR183.
const CondaTruststore = "truststore"

// The two variants of a pip row - ADR112 part 5, carried in Variant by decision
// of the owner 2026-10-27. They are the list pip trusts, and a command aimed at
// the wrong one edits a file pip does not read.
const (
	// PipTruststore - pip 24.2 and later, unless --use-deprecated=legacy-certs:
	// this machine's store through truststore, beside the certifi pip carries and
	// the one file named for verification.
	PipTruststore = "truststore"
	// PipCertifi - pip before 24.2, under legacy-certs, or where truststore cannot
	// be imported: the one file named for verification, or certifi alone.
	PipCertifi = "certifi"
)

// The four names that can hand pip the one file it verifies with, as a pip row
// spells them in SelectedBy - decided by the owner 2026-10-27, as the node row
// carries NODE_EXTRA_CA_CERTS. The first two are what requests reads from the
// environment, the third is the variable pip reads its cert option from, and the
// last is that option in pip's configuration files.
const (
	PipRequestsCABundle = "REQUESTS_CA_BUNDLE"
	PipCurlCABundle     = "CURL_CA_BUNDLE"
	PipCertVariable     = "PIP_CERT"
	PipCertSetting      = "cert"
)

// The two instances of the Windows platform store, spelled as Windows spells
// the two system store locations - CERT_SYSTEM_STORE_CURRENT_USER and
// CERT_SYSTEM_STORE_LOCAL_MACHINE, documented under CertOpenStore. They are
// identities, not display names, so they are not translated on any machine -
// inviolable rule 19.
//
// TWO ROWS RATHER THAN ONE - ADR103, decided by the owner 2026-10-14. A process
// running as this account builds its chains with one engine, and a service
// running as the machine builds them with the other. A root added to this
// account's store alone is the measured shape of "the browser works and the
// service does not", and one row could not say it.
const (
	InstanceCurrentUser  = "CurrentUser"
	InstanceLocalMachine = "LocalMachine"
)

// Valid reports whether the form is one this program declared.
func (f StoreForm) Valid() bool {
	_, ok := storeFormMeanings[f]
	return ok
}

// Meaning returns the declared meaning, for a surface that wants to explain it.
func (f StoreForm) Meaning() string { return storeFormMeanings[f] }

// String makes StoreForm printable without a conversion at every call site.
func (f StoreForm) String() string { return string(f) }

func (t *TrustStore) breach() string {
	switch {
	case t.Runtime == "":
		return "carries no runtime, and a store belonging to nothing is a row nobody can act on"
	case t.Instance == "":
		return "carries no instance, and a runtime alone cannot tell two stores of it apart"
	case !t.StoreForm.Valid():
		return fmt.Sprintf("carries the store form %q, which is outside the registry", t.StoreForm)
	case t.StoreForm == StoreFile && t.StorePath == "":
		return "calls the store a file and gives no path, and a path is the one thing a person needs to act"
	// A PATH BESIDE A COMPILED-IN LIST would be the one thing a person acts on,
	// and it would send them to edit a file the program never reads.
	case t.StoreForm == StoreBuiltin && t.StorePath != "":
		return "calls the store a list compiled into the program and gives a path, which no edit there would change"
	case t.TrustAnchorCount < 0:
		return fmt.Sprintf("reports %d trust anchors, which is not a count", t.TrustAnchorCount)
	// NEVER nil, and an empty slice is the answer. A nil here would be a
	// statement about US - that nobody looked - dressed as one about the machine.
	case t.SelectedBy == nil:
		return "carries no selection list at all, and an empty one is the answer when nothing selects this instance"
	// A PIP ROW SAYS WHICH LIST IT JUDGED, because the command depends on it. Only
	// a row that judged nothing - pip's own code could not say which list it
	// reads - may leave it empty.
	case t.Runtime == RuntimePip && t.Variant == "" && t.TrustsPresentedChain != nil:
		return "judges a chain for pip without saying which of pip's two lists it judged"
	case t.Runtime == RuntimePip && t.Variant != "" && t.Variant != PipTruststore && t.Variant != PipCertifi:
		return fmt.Sprintf("is a pip row of the variant %q, and only %q and %q say which list pip trusts",
			t.Variant, PipTruststore, PipCertifi)
	}

	if broken := t.stateBreach(); broken != "" {
		return broken
	}

	// A REFUSAL SAYS WHICH WAY, AND ONLY A REFUSAL MAY. The pairing is checked in
	// both directions for the same reason NotAssessed is: a store that refused a
	// chain and will not say how is silence about a failure, and one that
	// accepted it while naming a failure says two things at once.
	refused := t.TrustsPresentedChain != nil && !*t.TrustsPresentedChain
	switch {
	case refused && t.TrustFailure == "":
		return "refuses the presented chain and does not say in which way, and only one of those ways is fixable"
	case !refused && t.TrustFailure != "":
		return "names a way of refusing the presented chain that it did not refuse"
	case !refused && t.RefusalDetail != "":
		return "explains a refusal of the presented chain that it did not make"
	case t.TrustFailure != "" && !t.TrustFailure.Valid():
		return fmt.Sprintf("carries the trust failure %q, which is outside the registry", t.TrustFailure)
	// A LIST THAT WOULD CLOSE THE CHAIN answers only an unknown authority. On a
	// row that accepted, or refused another way, it would select a command that
	// changes nothing.
	case t.PlatformListCloses && t.TrustFailure != UnknownAuthority:
		return "says the platform's list would close the chain, and only a chain refused for an unknown authority is one more certificates close"
	}

	if broken := t.deferralBreach(); broken != "" {
		return broken
	}
	return t.remediationBreach()
}

// stateBreach refuses a row whose verdict, reason and counts do not agree.
//
// THE THIRD STATE IS CHECKED IN BOTH DIRECTIONS. An unassessed store with no
// reason is silence about a failure, and an assessed one carrying a reason
// says two things at once - either way a consumer cannot tell "does not
// trust" from "could not be read", which is the one distinction this row
// exists to make. A program that checks no certificate is the last form of
// that state, so its rules close this one.
func (t *TrustStore) stateBreach() string {
	switch {
	case t.TrustsPresentedChain == nil && t.NotAssessed == "":
		return "gives no verdict on the presented chain and does not say why, and silence about a failure is forbidden"
	case t.TrustsPresentedChain != nil && t.NotAssessed != "":
		return "gives a verdict on the presented chain and also says why it could not"
	case t.TrustsPresentedChain == nil && t.TrustAnchorCount != 0:
		return "could not read the store and still counts anchors in it, which nothing could have counted"
	case t.UnreadableCount < 0:
		return fmt.Sprintf("reports %d certificates it could not read, which is not a count", t.UnreadableCount)
	// ONLY A ROW THAT TRUSTS COUNTS WHAT IT COULD NOT READ - ADR128. A refusal
	// beside such a certificate may be the Go library's alone, and a row that
	// judged nothing has nothing to count beside.
	case t.UnreadableCount > 0 && (t.TrustsPresentedChain == nil || !*t.TrustsPresentedChain):
		return "counts certificates it could not read beside a chain it did not trust, and such a refusal cannot be told"
	}
	return t.uncheckedBreach()
}

// deferralBreach refuses a pointer at another row that could not mean anything.
//
// TWO KINDS OF ROW ARE DEFERRED TO, and the contract says which rather than
// accepting any pointer: the platform's own store, and for a package manager the
// node it runs with, whose list it uses unless it is given one of its own -
// decided by the owner 2026-12-15 for npm and 2026-12-21 for yarn and pnpm. Any
// other pointer, or a platform row deferring at all, would be one store judged
// twice under two names - the double count the field exists to prevent.
func (t *TrustStore) deferralBreach() string {
	if t.DefersTo == nil {
		return ""
	}
	if t.DefersTo.Runtime == RuntimeNode && RunsOnNode(t.Runtime) {
		return t.managerDeferralBreach()
	}
	switch {
	case t.DefersTo.Runtime != RuntimeSystemStore:
		return fmt.Sprintf("defers to a %q row, and only the platform's own store, or for a package manager the "+
			"node it runs with, is one a runtime defers to", t.DefersTo.Runtime)
	case t.DefersTo.Instance == "":
		return "defers to the platform's own store without saying which instance of it"
	case t.Runtime == RuntimeSystemStore:
		return "is the platform's own store and defers to it as well, which judges one store twice"
	case t.StoreForm != StoreSystem || t.StorePath != "":
		return "defers to the platform's own store and also names a file of its own"
	}
	return ""
}

// managerDeferralBreach refuses a package manager's row pointing at its node that
// says anything else about its list. Such a row uses the list compiled into that
// node, so it names no file - a path beside it would send somebody to edit what
// the manager never reads.
func (t *TrustStore) managerDeferralBreach() string {
	switch {
	case t.DefersTo.Instance == "":
		return "defers to a node row without saying which node"
	case t.StoreForm != StoreBuiltin || t.StorePath != "":
		return "defers to the node it runs with and also names a list of its own"
	}
	return ""
}

// remediationBreach is where the contract refuses a command that would waste
// somebody's time or send them to the wrong place.
//
// THESE ARE NOT STYLE RULES. Each one is a measured way this program could hand
// out a command that does nothing. A fix on a store with no path names no file.
// A fix on a store that ACCEPTS the chain fixes nothing. A fix on a store that
// refused for a reason other than an unknown authority - an expired certificate,
// a clock that is wrong - asks somebody to import a certificate that will not
// help, and they will wait for an effect that is never coming.
//
// THE CONDITION THIS CANNOT CHECK IS SAID HERE RATHER THAN LEFT OUT. Whether the
// chain the server sent was structurally COMPLETE is a fact about L4, not about
// a store, so it cannot live on this row - and it is the condition that
// separates "your store is missing a CA" from "the server did not send its
// intermediate". It is enforced where the fix is built, and it has its own test.
func (t *TrustStore) remediationBreach() string {
	if t.Fix == nil {
		return ""
	}
	refused := t.TrustsPresentedChain != nil && !*t.TrustsPresentedChain
	// THE PLATFORM'S OWN STORE IS THE ONE EXCEPTION TO THE FILE RULE - ADR103.
	// Its command adds a certificate to the store by the platform's own name for
	// it, so it names no file at all, and the rule below exists to stop a
	// FILE-shaped command reaching a store that never reads a file. Every other
	// runtime on a platform store - curl on Schannel is the measured one - stays
	// refused, because whatever it would be handed would be that trap.
	platformOwn := t.Runtime == RuntimeSystemStore && t.StoreForm == StoreSystem
	// PYTHON ON THE PLATFORM'S STORES IS THE THIRD EXCEPTION - ADR112 part 4. Its
	// list is the one the Windows stores gave it, so its command adds to this
	// account's store by the platform's name for it, as the platform's own row
	// does. The second is node's list, and a package manager's on it -
	// judgedNodesList.
	pathless := platformOwn || t.judgedNodesList() || t.Runtime == RuntimePython && t.StoreForm == StoreSystem
	switch {
	case !refused:
		return "carries a remediation command for a store that did not refuse the presented chain"
	case t.TrustFailure != UnknownAuthority:
		return fmt.Sprintf(
			"carries a remediation command for a store that refused the chain because %s, which importing a certificate does not repair",
			t.TrustFailure.Meaning())
	case platformOwn && t.StorePath != "":
		return "carries a remediation command for the platform's own store and a path beside it, and that store has no path to name"
	case !pathless && t.StoreForm != StoreFile:
		return "carries a remediation command for a store that is not a file, so the command could only name a file nobody chose"
	case !pathless && t.StorePath == "":
		return "carries a remediation command for a store with no path, and docs/20 rule 6 is that the path is the real one"
	}
	if broken := t.Fix.breach(); broken != "" {
		return broken
	}
	return ""
}

// judgedNodesList says this row judged the list compiled into a node, which is
// the second exception to the file rule in remediationBreach.
//
// NODE'S COMPILED-IN LIST - ADR111 part 7. Its commands set NODE_EXTRA_CA_CERTS
// or add to the file it names, which the list rule already keeps off StorePath.
// A PACKAGE MANAGER ON THAT SAME LIST is told nothing of its own and judges by
// its node's list, so it gets the node's commands when it judged that list itself
// rather than pointing at the node's row - ADR173.
func (t *TrustStore) judgedNodesList() bool {
	if t.StoreForm != StoreBuiltin {
		return false
	}
	return t.Runtime == RuntimeNode || RunsOnNode(t.Runtime) && t.DefersTo == nil
}
