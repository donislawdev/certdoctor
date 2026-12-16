package trust

import (
	"context"
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/fanout"
)

// family is one runtime family this machine has a probe for, in the order the
// descriptors declare it.
type family struct {
	descriptor Descriptor
	probe      Probe
}

// familyGrace is how long past the layer's time a family is still waited for -
// a second more than a probe waits for one program start (fanout.Grace, in
// probe's runWithin), so a probe that gave up on a start still hands back the
// rows it already holds - OBS265.
//
// WITH THE TWO EQUAL THEY GAVE UP IN THE SAME MOMENT, and the family usually
// lost. Seen on the owner's machine 2026-12-16 at the default limit: the whole
// python family left behind, where Python 3.14 and 3.15 each answer the probe's
// script in 1 to 4.5 s. The second is the time a probe has to build its rows
// from answers in hand, with every later start refused at once by its expired
// context - an ASSESSMENT, not a source.
const familyGrace = fanout.Grace + time.Second

// errAbandoned is the account of a family that had not answered familyGrace
// after its time ran out - OBS262.
var errAbandoned = fmt.Errorf("it was still waiting on something this program cannot stop "+
	"%v after its time ran out, so this run stopped waiting for it", familyGrace)

// fanOut asks every family side by side and returns one answer per family, at
// that family's own position - ADR118.
//
// THE GOROUTINE LIVES IN internal/core/fanout AND NOT HERE - ADR45, the same
// reason L3 and L4 give. This file says what to do per family, and the shared
// package says how many at a time and in what order.
//
// A FAMILY'S ROWS DO NOT DEPEND ON WHICH FAMILY ANSWERED FIRST. Each answer is
// placed at its family's index, so the matrix comes out in descriptor order on
// every run, however long each runtime took to start.
//
// A FAMILY STILL RUNNING familyGrace AFTER THE LAYER'S TIME IS LEFT BEHIND -
// OBS262, decided by the owner 2026-12-15. A probe starts programs, and a start
// that never returns from the system leaves nothing to stop: measured with probe
// S42, a Python install manager alias on Windows Server 2025 hung in
// CreateProcess. Every other family's rows stay, and this one's says it was not
// answered.
func (in Input) fanOut(ctx context.Context, chain [][]byte, families []family) ([]answer, error) {
	stop, release := fanout.GiveUpAfter(ctx, familyGrace)
	defer release()
	// A FAMILY THAT FELL OVER INSIDE ITS PROBE IS NOT WHAT COMES BACK AS AN
	// ERROR - askProbe turns that into the family's own row before it gets here.
	// What does come back is our own code falling over around it, and the slot
	// of that goroutine holds an answer with no descriptor at all.
	out, finished, err := fanout.Within(stop, len(families), func(i int) answer {
		return in.askFamily(ctx, families[i], chain)
	})
	for i, answered := range finished {
		if !answered {
			out[i] = answer{descriptor: families[i].descriptor, err: errAbandoned, timedOut: true}
		}
	}
	return out, err
}
