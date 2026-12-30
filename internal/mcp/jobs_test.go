package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// slow has the command line work until it is let go or stopped, the way a run
// is: when its context ends, so does the process, and there is no report.
func (s *served) slow() (letGo func()) {
	finish := make(chan struct{})
	whole := s.answers
	s.answers = func(ctx context.Context, r ranWith) child.Process {
		select {
		case <-finish:
			return whole(ctx, r)
		case <-ctx.Done():
			return child.Process{Stopped: ctx.Err(), Code: -1}
		}
	}
	return func() { close(finish) }
}

// TestALongDiagnosisGoesOnByItself is the whole life of a job, on a clock of the
// test's own: the call answers before an app would give up on it, the job is
// followed, and its result is read.
func TestALongDiagnosisGoesOnByItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.jobs.patience = answerWithin
		letGo := s.slow()
		began := time.Now()
		job := s.must("diagnose", sample["diagnose"])
		if waited := time.Since(began); waited != answerWithin {
			t.Errorf("the call answered after %v, want %v", waited, answerWithin)
		}
		if job["state"] != "running" || job["job"] != "j1" || job["result"] != nil || !strings.Contains(job["next"].(string), "job_status") {
			t.Fatalf("the job is %v", job)
		}
		if running := s.must("get_status", nil)["running"]; running != "j1, diagnose" {
			t.Errorf("the status says %v is running", running)
		}
		// Another diagnosis waits its turn, and says for whom when it does not come.
		s.refused("diagnose", sample["diagnose"], "Another diagnosis is still running (j1, diagnose)")
		letGo()
		done := s.must("job_status", object{"job": "j1"})
		if done["state"] != "done" || done["result"].(object)["report"] != "r1" || done["seconds"] != 40.0 {
			t.Errorf("the finished job is %v", done)
		}
		listed := s.must("job_status", nil)["jobs"].([]any)
		if len(listed) != 1 || listed[0].(object)["result"] != nil {
			t.Errorf("the list of jobs is %v", listed)
		}
		s.refused("job_status", object{"job": "j7"}, "There is no job \"j7\"", "j1")
	})
}

// TestARunningDiagnosisIsStopped in each of the four ways it can be, and says
// which it was.
func TestARunningDiagnosisIsStopped(t *testing.T) {
	stop := func(s *served) string {
		return s.must("stop_job", object{"job": "j1"})["failed"].(string)
	}
	follow := func(s *served) string {
		return s.must("job_status", object{"job": "j1"})["failed"].(string)
	}
	for name, c := range map[string]struct {
		how  func(s *served) string
		says string
	}{
		"by the assistant": {stop, "Stopped by the assistant. Reports finished before that are kept"},
		"by the person": {func(s *served) string {
			p := everything
			p.Diagnose = false
			s.allow(p)
			return follow(s)
		}, "Stopped, because the person no longer allows it."},
		"by a list that leaves the host out": {func(s *served) string {
			p := everything
			p.Hosts = []string{"other.test"}
			s.allow(p)
			return follow(s)
		}, "Stopped, because the person no longer allows it."},
		"by a wish to mask names": {func(s *served) string {
			p := everything
			p.Redact = true
			s.allow(p)
			return follow(s)
		}, "Stopped, because the person no longer allows it."},
		"by the end of the app": {func(s *served) string {
			s.jobs.end()
			return follow(s)
		}, "Stopped, because the assistant app closed the connection."},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := serve(t, everything)
			s.jobs.patience = answerWithin
			s.slow()
			s.must("diagnose", sample["diagnose"])
			if got := c.how(s); !strings.HasPrefix(got, c.says) {
				t.Errorf("stopped %s, the job says %q, want %q", name, got, c.says)
			}
			if len(s.reports.list()) != 0 {
				t.Errorf("stopped %s, a report was kept", name)
			}
		})
	}
}

// TestARunStopsOnceItReachesPastWhatIsAllowed: the host of the address is not
// the only thing a run rests on. Each of these was allowed when it began.
func TestARunStopsOnceItReachesPastWhatIsAllowed(t *testing.T) {
	address := "https://example.com"
	listed := everything
	listed.Hosts = []string{"example.com"}
	moved := everything
	moved.Folder = "/other"
	for name, c := range map[string]struct {
		tool  string
		in    object
		now   assistants.Permission
		stops bool
	}{
		"the address alone":           {"diagnose", object{"address": address}, listed, false},
		"a proxy off the list":        {"diagnose", object{"address": address, "with_variables": object{"HTTPS_PROXY": "http://p.test:1"}}, listed, true},
		"a script, whatever the list": {"diagnose", object{"address": address, "pac_url": "http://example.com/p.pac"}, listed, true},
		"one of several":              {"diagnose_many", object{"addresses": []string{address, "https://other.test"}}, listed, true},
		"another folder":              {"save_certificate", object{"report": "r1", "file": "root"}, moved, true},
		"another folder, not used":    {"diagnose", object{"address": address}, moved, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := serve(t, everything)
			s.jobs.patience = answerWithin
			s.must("diagnose", sample["diagnose"])
			letGo := s.slow()
			s.must(c.tool, c.in)
			s.allow(c.now)
			time.Sleep(2 * lookEvery)
			letGo()
			job := s.must("job_status", object{"job": "j2"})
			if failed := fmt.Sprint(job["failed"]); strings.Contains(failed, "no longer allows it") != c.stops {
				t.Errorf("%s: the job ended as %v", name, job)
			}
		})
	}
}

// TestAResultWithNamesIsNotToldOnceTheyAreMasked: the run ended before the person
// asked for masked reports, so nothing stopped it, and what it came to waits in
// the job.
func TestAResultWithNamesIsNotToldOnceTheyAreMasked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.jobs.patience = answerWithin
		letGo := s.slow()
		s.must("diagnose", sample["diagnose"])
		letGo()
		if told := s.must("job_status", object{"job": "j1"}); told["result"] == nil {
			t.Fatalf("the finished job is %v", told)
		}
		p := everything
		p.Redact = true
		s.allow(p)
		for _, tool := range []string{"job_status", "stop_job"} {
			told := s.must(tool, object{"job": "j1"})
			if told["result"] != nil || !strings.Contains(fmt.Sprint(told["next"]), "asks for reports without them") {
				t.Errorf("%s tells %v", tool, told)
			}
		}
		// One that masked them is told whole.
		s.must("diagnose", sample["diagnose"])
		if told := s.must("job_status", object{"job": "j2"}); told["result"] == nil {
			t.Errorf("the masked job is %v", told)
		}
		// And while a call waits for a job, the person may take everything back.
		s.slow()
		s.must("diagnose", sample["diagnose"])
		time.AfterFunc(5*time.Second, func() { s.allow(assistants.Permission{}) })
		s.refused("job_status", object{"job": "j3"}, "has not allowed assistants")
	})
}

// TestRunsTakeTurns: more calls than may run at once all get their answer, no
// more than mostRuns of them at a time, and one that gave up waiting never runs.
func TestRunsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		now, most, all := 0, 0, 0
		run := inTurn(func(context.Context, []string, []byte, map[string]string) child.Process {
			mu.Lock()
			now, all = now+1, all+1
			most = max(most, now)
			mu.Unlock()
			time.Sleep(time.Second)
			mu.Lock()
			now--
			mu.Unlock()
			return child.Process{Out: []byte("x")}
		})
		var calls sync.WaitGroup
		for range 3 * mostRuns {
			calls.Go(func() {
				if p := run(t.Context(), nil, nil, nil); len(p.Out) == 0 {
					t.Error("a call that waited its turn got nothing")
				}
			})
		}
		synctest.Wait()
		tired, stop := context.WithTimeout(t.Context(), time.Millisecond)
		defer stop()
		if p := run(tired, nil, nil, nil); p.Stopped == nil || len(p.Out) != 0 {
			t.Errorf("a call that gave up waiting came to %+v", p)
		}
		calls.Wait()
		if most != mostRuns || all != 3*mostRuns {
			t.Errorf("%d ran at once and %d in all, want %d and %d", most, all, mostRuns, 3*mostRuns)
		}
	})
}

// TestACancelledCallStopsItsDiagnosis and gives the next one its turn at once.
func TestACancelledCallStopsItsDiagnosis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.slow()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, refused := s.callIn(ctx, "diagnose", sample["diagnose"]); !strings.Contains(refused, "cancelled the call") {
			t.Errorf("the cancelled call said %q", refused)
		}
		s.answers = func(context.Context, ranWith) child.Process { return child.Process{Out: report(t, "example-com")} }
		began := time.Now()
		s.must("diagnose", sample["diagnose"])
		if waited := time.Since(began); waited > 0 {
			t.Errorf("the next diagnosis waited %v for its turn", waited)
		}
	})
}

// TestADiagnosisThatNeverEndsIsStoppedByItsLimit, a little after the limit it was
// given, so that nothing waits for it for ever.
func TestADiagnosisThatNeverEndsIsStoppedByItsLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.jobs.patience = time.Hour
		s.slow()
		began := time.Now()
		s.refused("diagnose", object{"address": "https://example.com", "timeout_seconds": 5}, "long after its time limit")
		if took := time.Since(began); took != 5*time.Second+child.Grace {
			t.Errorf("it was stopped after %v", took)
		}
	})
}

// TestAFaultEndsTheJobAndNotTheServer has the work panic.
func TestAFaultEndsTheJobAndNotTheServer(t *testing.T) {
	s := serve(t, everything)
	whole := s.answers
	s.answers = func(context.Context, ranWith) child.Process { panic("planted") }
	s.refused("diagnose", sample["diagnose"], "failed inside this program")
	s.answers = whole
	s.must("diagnose", sample["diagnose"])
}

// TestNothingStartsOnceItIsNotAllowed covers the wait for a turn: the person may
// have said no, or the app may be gone, by the time it comes.
func TestNothingStartsOnceItIsNotAllowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serve(t, everything)
		s.jobs.slot <- struct{}{} // somebody else's turn
		go func() {
			time.Sleep(5 * time.Second)
			s.allow(assistants.Permission{Read: true})
			<-s.jobs.slot
		}()
		s.refused("diagnose", sample["diagnose"], "no longer allows it. Nothing was done")
		s.allow(everything)
		s.jobs.end()
		s.refused("diagnose", sample["diagnose"], "closed the connection. Nothing was done")
		s.jobs.slot <- struct{}{}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, refused := s.callIn(ctx, "diagnose", sample["diagnose"]); !strings.Contains(refused, "cancelled") {
			t.Errorf("a call cancelled while it waited said %q", refused)
		}
		<-s.jobs.slot
		if len(s.runs()) != 0 {
			t.Error("something was run")
		}
	})
}

// TestTheServerDoesNotWaitForEverForARunThatDoesNotStop is the end of a server
// whose last run ignores being stopped.
func TestTheServerDoesNotWaitForEverForARunThatDoesNotStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		js := newJobs(protocol.NewLog(io.Discard, "test"), time.Second)
		js.slot <- struct{}{}
		began := time.Now()
		js.settle(settlesWithin)
		if waited := time.Since(began); waited != settlesWithin {
			t.Errorf("it waited %v, want %v", waited, settlesWithin)
		}
		js.log.End(time.Second)
	})
}

// TestOnlyTheNewestAreKept holds the bounds of what a server that runs for weeks
// remembers: jobs, reports, and the bytes of those.
func TestOnlyTheNewestAreKept(t *testing.T) {
	s := serve(t, everything)
	for range keptReports + 5 {
		s.must("diagnose", sample["diagnose"])
	}
	kept := s.reports.list()
	if len(kept) != keptReports || kept[0].id != "r6" || kept[len(kept)-1].id != fmt.Sprintf("r%d", keptReports+5) {
		t.Errorf("%d reports are kept, from %s", len(kept), kept[0].id)
	}
	if listed := s.jobs.list(); len(listed) != keptJobs || listed[len(listed)-1].id != "j35" {
		t.Errorf("%d jobs are kept", len(listed))
	}
	var full shelf
	big := kept[0]
	big.raw = make([]byte, keptBytes/2)
	for range 3 {
		full.put(big)
	}
	if left := full.list(); len(left) != 2 || left[1].id != "r3" {
		t.Errorf("%d reports of half the room each are kept", len(left))
	}
	big.raw = make([]byte, keptBytes+1)
	if full.put(big); len(full.list()) != 1 {
		t.Error("the newest report is not kept when it alone fills the room")
	}
}

// TestWhyAJobStoppedGoesBeforeWhatItLookedLikeInside, so an assistant reads
// "stopped by the person" and not the error of a process that was ended.
func TestWhyAJobStoppedGoesBeforeWhatItLookedLikeInside(t *testing.T) {
	s := serve(t, everything)
	j := &job{tool: "t", cancel: func(error) {}, done: make(chan struct{})}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errForbidden)
	s.jobs.slot <- struct{}{}
	s.jobs.run(ctx, j, func(context.Context, protocol.Progress) (any, error) { return nil, errors.New("broken pipe") })
	if got := (&call{session: s.session}).about(j); got.Failed != "Stopped, because the person no longer allows it." {
		t.Errorf("the job says %q", got.Failed)
	}
}
