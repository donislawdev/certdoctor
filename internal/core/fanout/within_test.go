package fanout

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Within's own tests - OBS262. Each one bounds its own wait, so a Within that
// went back to waiting for every attempt fails here instead of hanging.

// stuck is an attempt that does not return until the test lets it, or until a
// bound no passing run comes near.
type stuck struct {
	free chan struct{}
	once sync.Once
}

func newStuck() *stuck { return &stuck{free: make(chan struct{})} }

func (s *stuck) wait() {
	select {
	case <-s.free:
	case <-time.After(10 * time.Second):
	}
}

func (s *stuck) release() { s.once.Do(func() { close(s.free) }) }

func stopIn(t *testing.T, d time.Duration) context.Context {
	stop, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return stop
}

// TestWithinRunsEveryIndexOnceAndPlacesItsAnswer is the promise Over makes,
// kept by Within when nothing gets stuck.
func TestWithinRunsEveryIndexOnceAndPlacesItsAnswer(t *testing.T) {
	for _, count := range []int{1, AtOnce, AtOnce + 1, 3 * AtOnce} {
		seen := make([]atomic.Int64, count)
		results, finished, err := Within(context.Background(), count, func(i int) int {
			seen[i].Add(1)
			return i * 10
		})
		if err != nil {
			t.Fatalf("with %d attempts: %v", count, err)
		}
		for i := range count {
			if seen[i].Load() != 1 || results[i] != i*10 || !finished[i] {
				t.Errorf("with %d attempts, index %d ran %d time(s), holds %d and finished=%v",
					count, i, seen[i].Load(), results[i], finished[i])
			}
		}
	}
}

// TestWithinReturnsWhenStopIsDone is OBS262 itself: an attempt that never
// returns may not hold the caller past stop.
//
// THE CANARY IS THE BOUND. Were Within to wait for every attempt, it would come
// back only when the stuck one gave up after ten seconds, and the elapsed time
// below says so.
func TestWithinReturnsWhenStopIsDone(t *testing.T) {
	s := newStuck()
	defer s.release()

	began := time.Now()
	results, finished, err := Within(stopIn(t, 100*time.Millisecond), 3, func(i int) string {
		if i == 1 {
			s.wait()
			return "late"
		}
		return "on time"
	})
	if elapsed := time.Since(began); elapsed > 3*time.Second {
		t.Fatalf("Within came back after %v, with stop done at 100ms - it waited for the stuck attempt", elapsed)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !finished[0] || !finished[2] || finished[1] {
		t.Errorf("finished = %v, and only index 1 was stuck", finished)
	}
	if results[0] != "on time" || results[1] != "" {
		t.Errorf("results = %q", results)
	}
}

// TestALateAnswerIsThrownAway checks that the stuck attempt's answer, when it
// does come, lands nowhere the caller can see - under -race, a late write into
// the slice the caller holds is the data race this shape exists to avoid.
func TestALateAnswerIsThrownAway(t *testing.T) {
	s := newStuck()
	var returned sync.WaitGroup
	returned.Add(1)

	results, finished, _ := Within(stopIn(t, 50*time.Millisecond), 1, func(int) int {
		defer returned.Done()
		s.wait()
		return 7
	})
	s.release()
	returned.Wait()

	if finished[0] || results[0] != 0 {
		t.Errorf("an attempt that answered after Within returned changed what it returned: %v, %v", results, finished)
	}
}

// TestAStuckAttemptHoldsOnePlaceNotTheRest is the window. With waves, the
// attempts after the first AtOnce would not start until the stuck one ended,
// and they would come back unfinished.
func TestAStuckAttemptHoldsOnePlaceNotTheRest(t *testing.T) {
	s := newStuck()
	defer s.release()
	count := AtOnce + 3

	_, finished, _ := Within(stopIn(t, 2*time.Second), count, func(i int) int {
		if i == 0 {
			s.wait()
		}
		return i
	})
	for i := 1; i < count; i++ {
		if !finished[i] {
			t.Errorf("index %d did not finish beside one stuck attempt - finished = %v", i, finished)
		}
	}
}

// TestWithinKeepsTheCeiling is TestNoMoreThanEightRunAtOnce for the window: the
// number written out, and reached, so neither a wider window nor one at a time
// passes.
func TestWithinKeepsTheCeiling(t *testing.T) {
	const ceiling = 8
	var inFlight, peak atomic.Int64
	crowded := make(chan struct{})
	var once sync.Once

	Within(context.Background(), 2*ceiling, func(int) int {
		now := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			was := peak.Load()
			if now <= was || peak.CompareAndSwap(was, now) {
				break
			}
		}
		if now > ceiling {
			once.Do(func() { close(crowded) })
		}
		select {
		case <-crowded:
		case <-time.After(250 * time.Millisecond):
		}
		return 0
	})
	if got := peak.Load(); got != ceiling {
		t.Errorf("the widest moment held %d attempts and the window allows %d", got, ceiling)
	}
}

// TestWithinCatchesAPanicAndNamesTheFirstIndex is ADR67 for Within.
func TestWithinCatchesAPanicAndNamesTheFirstIndex(t *testing.T) {
	_, finished, err := Within(context.Background(), 4, func(i int) int {
		if i == 1 || i == 3 {
			panic("planted")
		}
		return i
	})
	if err == nil || !strings.Contains(err.Error(), "attempt 1 fell over") {
		t.Fatalf("err = %v, want the first fallen attempt by index", err)
	}
	if !finished[1] {
		t.Error("an attempt that fell over did come back, and finished says it did not")
	}
}

// TestWithinWithNothingToDo is state (D) from docs/02.
func TestWithinWithNothingToDo(t *testing.T) {
	for _, count := range []int{0, -1} {
		results, finished, err := Within(context.Background(), count, func(int) int { return 1 })
		if len(results) != 0 || len(finished) != 0 || err != nil {
			t.Errorf("count %d gave %v, %v, %v", count, results, finished, err)
		}
	}
}

// TestGiveUpWaitsThreeSecondsPastTheDeadline writes the number out rather than
// reading Grace, so widening it is a change somebody has to make here too.
func TestGiveUpWaitsThreeSecondsPastTheDeadline(t *testing.T) {
	// An hour ahead, so the deadline three seconds past it has not passed either.
	deadline := time.Now().Add(time.Hour)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	cancel()

	stop, release := GiveUp(ctx)
	defer release()
	got, set := stop.Deadline()
	if !set || !got.Equal(deadline.Add(3*time.Second)) {
		t.Errorf("GiveUp's deadline is %v (set %v), want three seconds past %v", got, set, deadline)
	}
	if stop.Err() != nil {
		t.Error("GiveUp was done as soon as ctx was cancelled - the attempts' own answers would be dropped")
	}
}

// TestGiveUpWithoutADeadlineWaitsForEveryAttempt is the one case GiveUp has no
// moment to count from.
func TestGiveUpWithoutADeadlineWaitsForEveryAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stop, release := GiveUp(ctx)
	if _, set := stop.Deadline(); set || stop.Err() != nil {
		t.Errorf("GiveUp without a deadline has deadline set=%v and err=%v", set, stop.Err())
	}
	release()
	if stop.Err() == nil {
		t.Error("the release function does not release")
	}
}
