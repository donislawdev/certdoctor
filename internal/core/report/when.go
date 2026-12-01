package report

import "time"

// When writes a moment from a certificate, or from this machine's clock, for a
// sentence - ADR157.
//
// IN UTC, BECAUSE THAT IS WHAT A CERTIFICATE CARRIES. RFC 5280 section
// 4.1.2.5 has both validity times in UTC, and turning them into a local time
// would put this machine's time zone into a sentence about a server. A date is
// enough for a certificate that ended years ago, so precise adds the time of
// day only when the caller asks for it: when the moment and the clock fall on
// the same day, a sentence giving two equal dates would say nothing.
//
// The layout is ISO 8601 and never a local convention - inviolable rule 36.
func When(t time.Time, precise bool) string {
	if precise {
		return t.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	return t.UTC().Format(time.DateOnly)
}

// SentExpired is the clause L4's line opens with when a certificate the server
// sent besides its leaf is past its validity, and SentNotYetValid the one for a
// certificate whose validity has not started.
//
// ONE BUILDER FOR THE LINE AND FOR RECOGNISING IT - ADR157, the way
// NotSetSummary serves ADR137. L4 only warns about such a certificate, because a
// client can build its path around it, and when every refusing store gives the
// same reason the verdict quotes L4's line after the stores' count. It knows the
// line is this one by rebuilding the clause from a certificate in the chain on
// the same page, never by searching the text for words.
func SentExpired(subject string, notAfter time.Time, precise bool) string {
	return subject + ", which the server sent, expired on " + When(notAfter, precise)
}

// SentNotYetValid is SentExpired's twin for the other end of the validity.
func SentNotYetValid(subject string, notBefore time.Time, precise bool) string {
	return subject + ", which the server sent, is valid only from " + When(notBefore, precise)
}
