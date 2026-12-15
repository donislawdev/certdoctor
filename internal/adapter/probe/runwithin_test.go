package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// pastDeadline is a context whose deadline passed Grace minus d ago, so the
// moment runWithin gives up comes d from now - OBS262, without a test that
// waits the whole Grace out.
func pastDeadline(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(d-3*time.Second))
	t.Cleanup(cancel)
	return ctx
}

// TestAStartThatNeverReturnsIsLeftBehind is OBS262 at the process start.
//
// THE CANARY IS THE BOUND: a runWithin that waited for run would come back only
// when the planted start gave up after ten seconds.
func TestAStartThatNeverReturnsIsLeftBehind(t *testing.T) {
	free := make(chan struct{})
	defer close(free)

	began := time.Now()
	ran, gone := runWithin(pastDeadline(t, 100*time.Millisecond), func() error {
		select {
		case <-free:
		case <-time.After(10 * time.Second):
		}
		return nil
	})
	if elapsed := time.Since(began); elapsed > 3*time.Second {
		t.Fatalf("runWithin came back after %v - it waited for a start that never returned", elapsed)
	}
	if ran != nil || !errors.Is(gone, context.DeadlineExceeded) {
		t.Errorf("ran = %v, gone = %v, want the deadline named as why this program stopped waiting", ran, gone)
	}
}

// TestAStartLeftBehindIsNamedAndReadsNoOutput is what start hands back when it
// stopped waiting: the program's path in front of why, the deadline under it,
// and no output - a Run left behind may still be writing it.
//
// THE CANARY is the same program coming back in time: then its output is read.
func TestAStartLeftBehindIsNamedAndReadsNoOutput(t *testing.T) {
	free := make(chan struct{})
	defer close(free)
	stdout := cappedWriter{kept: []byte("late")}

	out, err := finish(pastDeadline(t, 0), "/opt/tool/bin/planted", func() error {
		<-free
		return nil
	}, &stdout, &cappedWriter{})
	if out != (Output{}) || err == nil || !errors.Is(err, context.DeadlineExceeded) ||
		!strings.HasPrefix(err.Error(), "/opt/tool/bin/planted had not come back") {
		t.Errorf("finish gave %+v, %v", out, err)
	}

	out, err = finish(context.Background(), "/opt/tool/bin/planted", func() error { return nil }, &stdout, &cappedWriter{})
	if err != nil || out.Stdout != "late" {
		t.Errorf("canary: a program that came back gave %+v, %v", out, err)
	}
}

// TestARunThatComesBackIsHandedOn is the ordinary case: Run's own error, and no
// claim that anything was left behind.
func TestARunThatComesBackIsHandedOn(t *testing.T) {
	refused := errors.New("planted exit")
	ran, gone := runWithin(context.Background(), func() error { return refused })
	if !errors.Is(ran, refused) || gone != nil {
		t.Errorf("ran = %v, gone = %v", ran, gone)
	}
}

// TestARunThatFallsOverIsNotASuccess keeps a panic from reading as a program
// that exited zero with nothing to say.
func TestARunThatFallsOverIsNotASuccess(t *testing.T) {
	_, gone := runWithin(context.Background(), func() error { panic("planted") })
	if gone == nil {
		t.Error("a run that fell over came back as if it had answered")
	}
}
