package screens

import "github.com/donislawdev/certdoctor/internal/gui/parts"

// clock is the time a run has taken as a screen shows it: the words, set in
// place, and the track of its limit - shown only when there is a limit,
// because a bar that never fills says something false. The running screen
// has one, and so has the dialog that runs a diagnosis again to save the
// authority's certificate.
type clock struct {
	time  *parts.Changing
	track *parts.Track
}

func newClock() clock {
	return clock{time: parts.NewChanging(parts.BodyMuted, ""), track: parts.NewTrack(0)}
}

// show sets the words, the share of the limit gone, and whether there is a
// limit to draw a share of.
func (c clock) show(text string, share float32, bounded bool) {
	c.time.Set(text)
	c.track.SetShare(share)
	if bounded {
		c.track.Show()
	} else {
		c.track.Hide()
	}
}
