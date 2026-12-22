package report

// PACDirective is one entry of a script's answer.
//
// THE VOCABULARY OF KEYWORDS IS NOT DECLARED HERE, for the reason ProxyStack
// gives about stacks and rules: the closed list lives beside the code that
// parses it, in internal/core/pac, and a second copy would be one string in two
// places - the shape OBS50 measures.
type PACDirective struct {
	// Kind is the keyword as the file spelled it, upper cased.
	Kind string
	// Endpoint is the "host:port" that followed it, empty for DIRECT.
	Endpoint string
	// Recognised says whether this program knows the keyword.
	//
	// AN UNKNOWN KEYWORD IS CARRIED RATHER THAN DROPPED - inviolable rule 15. A
	// directive quietly discarded would let a report say a client goes direct
	// when the file named something we failed to read.
	Recognised bool
}

// PACScript is the body of an automatic configuration script finding: one
// script, and what it says about this target.
//
// THE OUTCOME IS A PLAIN STRING HERE, the same decision ProxyStack makes about
// stacks and rules. The closed list of outcomes lives in internal/core/pac
// beside the evaluator that produces them, and declaring the same seven
// literals again in this package would buy nothing: this package cannot check
// membership of a list it must not import.
type PACScript struct {
	// URL is the address the script was named at.
	URL string
	// NamedBy are the things that pointed at this script, in report order - a
	// stack name, or the token for the command line.
	//
	// IT IS A LIST BECAUSE ONE SCRIPT HAS SEVERAL NAMERS. Two Windows stacks
	// routinely hold one AutoConfigURL, and saying so once with both names is
	// the answer; saying it twice would be two rows that can disagree.
	NamedBy []string
	// Fetched says whether the bytes were retrieved at all.
	Fetched bool
	// Detail is why it could not be fetched, or an extra sentence about what
	// was. A script that was not fetched without one is refused below: that is
	// a defect here rather than a fact about somebody's machine.
	Detail string
	// Outcome is what the evaluation made of the file, empty when nothing was
	// evaluated.
	Outcome string
	// Answer is the string the file returned, kept verbatim so a report can
	// quote the file rather than our reading of it.
	//
	// IT IS WITHHELD UNDER --redact RATHER THAN MASKED, and for the same reason
	// ProxyStack.Bypass is: it is a sentence in somebody else's grammar holding
	// a bare "host:port", which no masking rule recognises as a machine. The
	// diagnostic content survives in Directives, whose endpoints go through the
	// same pseudonym map as every other address in the document.
	Answer string
	// Directives are the entries the answer named, in the order it listed them.
	// Empty for every outcome but an answer.
	Directives []PACDirective
	// Selected is the first entry a client would follow, or nil when the answer
	// named none this program recognises.
	Selected *PACDirective
	// Asked names every distinct host this script sent to a resolver while it
	// decided, in the order it first asked about each. It is nil for a script
	// that never ran and empty for one that ran without asking anything.
	//
	// IT IS HERE BECAUSE NOTHING ELSE IN THIS DOCUMENT CAN SHOW IT. Inviolable
	// rule 16 is a list of PLACES, and a resolver is on it, so every query a PAC
	// file provokes is already permitted - what somebody else's file chooses is
	// the QUESTION, and a question carries whatever they put in it. No guard in
	// this program sees that, because nothing about it is a connection somewhere
	// new. Printing the names is what makes the channel visible, and wiring the
	// resolver was made conditional on this field existing.
	//
	// IT IS MASKED RATHER THAN WITHHELD UNDER --redact, unlike Answer one field
	// up. These are bare host names, which is exactly the shape the pseudonym
	// map handles, so a reader still learns HOW MANY names left the machine and
	// whether one repeats - while the internal names themselves do not travel
	// into a ticket.
	Asked []string
	// Caveats are our sentences about what this row does not settle. They are
	// OUR prose about somebody else's file, never its text.
	Caveats []string
}

// breach refuses the states that would make a script row say something nobody
// established.
//
// THE COSTLY MISTAKE HERE IS A SCRIPT THAT WAS NEVER FETCHED COMING BACK
// LOOKING LIKE ONE THAT WAS EVALUATED AND SAID NOTHING. Those two send a reader
// to different places - a web server nobody can reach, against a file that
// answers - so the prohibitions below are what keeps them apart.
func (p *PACScript) breach() string {
	if p.URL == "" {
		return "carries what an automatic configuration script says without saying where the script was"
	}
	if len(p.NamedBy) == 0 {
		return "carries an automatic configuration script that nothing on this machine and nobody pointed at"
	}
	for _, namer := range p.NamedBy {
		if namer == "" {
			return "counts an unnamed source among the things that pointed at this script"
		}
	}
	if !p.Fetched {
		if p.Detail == "" {
			return "says an automatic configuration script could not be fetched and does not say why, " +
				"which is a defect here rather than an answer about that machine"
		}
		if p.Outcome != "" || p.Answer != "" || len(p.Directives) > 0 || p.Selected != nil {
			return "says an automatic configuration script could not be fetched and reports what it said"
		}
		return ""
	}
	if p.Outcome == "" {
		return "reports an automatic configuration script that was fetched and never says what running it came to"
	}
	if p.Selected != nil && len(p.Directives) == 0 {
		return "names the entry a client would follow while listing no entries at all"
	}
	for _, directive := range p.Directives {
		if directive.Kind == "" {
			return "lists an entry of a script's answer with no keyword, which is nothing anybody could act on"
		}
	}
	return ""
}
