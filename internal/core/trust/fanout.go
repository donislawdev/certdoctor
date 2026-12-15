package trust

import (
	"context"
	"errors"

	"github.com/donislawdev/certdoctor/internal/core/fanout"
)

// family is one runtime family this machine has a probe for, in the order the
// descriptors declare it.
type family struct {
	descriptor Descriptor
	probe      Probe
}

// errAbandoned is the account of a family that had not answered Grace after
// its time ran out - OBS262.
var errAbandoned = errors.New("it was still waiting on something this program cannot stop " +
	"3s after its time ran out, so this run stopped waiting for it")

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
// A FAMILY STILL RUNNING Grace AFTER THE LAYER'S TIME IS LEFT BEHIND - OBS262,
// decided by the owner 2026-12-15. A probe starts programs, and a start that
// never returns from the system leaves nothing to stop: measured with probe S42,
// a Python install manager alias on Windows Server 2025 hung in CreateProcess.
// Every other family's rows stay, and this one's says it was not answered.
func (in Input) fanOut(ctx context.Context, chain [][]byte, families []family) ([]answer, error) {
	stop, release := fanout.GiveUp(ctx)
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
