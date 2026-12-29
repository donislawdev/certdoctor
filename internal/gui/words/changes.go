package words

// The words of the comparison with the run before, in a file of their own for
// the reason settings.go gives.
//
// A NUMBER STANDS AFTER A COLON, never before the thing it counts: a language
// with more than one plural would need a sentence for each, and this reads
// the same for one store and for five.

const (
	ChangesTitle Key = "changes.title"
	// ChangesSince takes the time of the run compared with.
	ChangesSince Key = "changes.since"
	// ChangesRail takes how many things changed and the time of that run.
	ChangesRail Key = "changes.rail"

	// The sentences under the verdict.
	ChangesResult Key = "changes.result"
	ChangesStill  Key = "changes.still"
	ChangesGained Key = "changes.gained"
	ChangesLost   Key = "changes.lost"
	// ChangesThrough takes how many programs went past the proxy and do not now.
	ChangesThrough Key = "changes.through"
	ChangesReason  Key = "changes.reason"
	ChangesSent    Key = "changes.sent"
	ChangesListed  Key = "changes.listed"
	ChangesNone    Key = "changes.none"
	// A command that sets a variable the run may not have been given.
	ChangesAccount Key = "changes.account"
	ChangesShell   Key = "changes.shell"

	// The page that lists every change.
	ChangesPage       Key = "changes.page"
	ChangesResultCard Key = "changes.card.result"
	ChangesStoresCard Key = "changes.card.stores"
	ChangesLayersCard Key = "changes.card.layers"
	ChangesLeafCard   Key = "changes.card.leaf"
	ChangesThen       Key = "changes.then"
	ChangesNow        Key = "changes.now"
	ChangesSaid       Key = "changes.said"
	ChangesAbsent     Key = "changes.absent"
)

var changes = map[Key]string{
	ChangesTitle: "What changed",
	ChangesSince: "Compared with the run at %s.",
	ChangesRail:  "Changes: %d, since %s",

	ChangesResult:  "The result went from %s to %s.",
	ChangesStill:   "The result is still %s.",
	ChangesGained:  "Trust stores that now trust this server: %d.",
	ChangesLost:    "Trust stores that no longer trust this server: %d.",
	ChangesThrough: "Programs that now go through the proxy: %d.",
	ChangesReason:  "The result is still %s, but the report explains it differently.",
	ChangesSent:    "The server sent another certificate.",
	ChangesListed:  "Listed under What changed: %d.",
	ChangesNone:    "Nothing changed: every layer and every trust store has the same result, and every program goes to the server the same way.",
	ChangesAccount: "If you ran a setx command, close Cert Doctor and open it again before you check: " +
		"this window may still have the old value.",
	ChangesShell: "If you ran an export command, only the terminal you typed it in has the variable. " +
		"To check it, run certdoctor there.",

	ChangesPage: "Compared with the run at %s, of the same address with the same options. " +
		"The window keeps the earlier report until you close it and writes it nowhere.",
	ChangesResultCard: "Result",
	ChangesStoresCard: "Trust stores",
	ChangesLayersCard: "Layers",
	ChangesLeafCard:   "Certificate the server sent",
	ChangesThen:       "Then",
	ChangesNow:        "Now",
	ChangesSaid:       "What the earlier report said",
	ChangesAbsent:     "Not found",
}
