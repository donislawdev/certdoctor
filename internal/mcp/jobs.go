package mcp

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// This file is everything in the server that runs beside something else: the
// diagnoses, and the reports the calls share. The guard over concurrency names
// it with the number of goroutines it starts (serverAllowlist), and no other
// file of this package holds a lock or a channel.

const (
	// lookEvery is how often a running job is asked whether it is still allowed,
	// and how often a waiting call reports its progress.
	lookEvery = time.Second
	// keptJobs is how many jobs an assistant can still read.
	keptJobs = 10
	// mostRuns is how many runs of the command line go on at once: the one
	// diagnosis there can be, and questions that take a moment.
	mostRuns = 4
)

// runner is Connection.Run.
type runner func(ctx context.Context, args []string, input []byte, set map[string]string) child.Process

// inTurn is run with at most mostRuns of them at once. The others wait for as
// long as their own limit lets them.
func inTurn(run runner) runner {
	turns := make(chan struct{}, mostRuns)
	return func(ctx context.Context, args []string, input []byte, set map[string]string) child.Process {
		select {
		case turns <- struct{}{}:
			defer func() { <-turns }()
			return run(ctx, args, input, set)
		case <-ctx.Done():
			return child.Process{Stopped: ctx.Err()}
		}
	}
}

// Why a job was stopped, other than by its own work.
var (
	errStopped   = errors.New("stopped by the assistant")
	errCancelled = errors.New("stopped, because the assistant cancelled the call")
	errForbidden = errors.New("stopped, because the person no longer allows it")
	errGone      = errors.New("stopped, because the assistant app closed the connection")
	errPanicked  = errors.New("the work failed inside this program. The log of the server says why")
)

// work is what a job does.
type work func(ctx context.Context, tell protocol.Progress) (any, error)

// job is one piece of work that connects somewhere: a diagnosis, or several.
type job struct {
	id, tool string
	// masked is whether names were masked in what it makes.
	masked  bool
	started time.Time
	cancel  context.CancelCauseFunc
	done    chan struct{}

	mu       sync.Mutex
	at, of   float64
	progress string
	took     time.Duration
	result   any
	err      error
}

// JobAnswer is a job as a tool answers with it.
type JobAnswer struct {
	Job      string `json:"job"`
	Tool     string `json:"tool"`
	State    string `json:"state"`
	Seconds  int    `json:"seconds"`
	Progress string `json:"progress,omitempty"`
	Result   any    `json:"result,omitzero"`
	Failed   string `json:"failed,omitempty"`
	Next     string `json:"next,omitempty"`
}

// tell records how far the work is.
func (j *job) tell(done, total float64, note string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.at, j.of, j.progress = done, total, note
}

// far is what tell recorded last.
func (j *job) far() (done, total float64, note string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.at, j.of, j.progress
}

// running is whether the work goes on. With a tick, it waits for one first.
func (j *job) running(tick <-chan time.Time) bool {
	if tick != nil {
		select {
		case <-j.done:
		case <-tick:
		}
	}
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

// about is a job as the person lets it be told now.
func (c *call) about(j *job) JobAnswer {
	running := j.running(nil)
	j.mu.Lock()
	defer j.mu.Unlock()
	a := JobAnswer{Job: j.id, Tool: j.tool, State: "done", Seconds: int(j.took.Seconds()), Result: j.result}
	switch {
	case running:
		a.State, a.Seconds, a.Progress, a.Result = "running", int(time.Since(j.started).Seconds()), j.progress, nil
		a.Next = fmt.Sprintf("It goes on by itself. Call job_status with the job %q in a few seconds to read the result, or stop_job to end it.", j.id)
	case j.err != nil:
		a.State, a.Failed = "failed", c.told(j.err)
	case c.allowed.Redact && !j.masked:
		a.Result, a.Next = nil, "What it came to holds host names and paths, and the person using this computer now asks for reports without them. Diagnose the address again for a masked one."
	}
	return a
}

// jobs are the diagnoses of one connection, one at a time.
//
// ONE, because a diagnosis asks a dozen programs on this computer at once and
// gives each of them a few seconds. Two beside each other would make both run
// into those limits, and both reports would say "not assessed" about programs
// that answer in time.
type jobs struct {
	log *protocol.Log
	// patience is how long a call waits for its job.
	patience time.Duration
	// slot is held by the job that runs.
	slot chan struct{}

	mu    sync.Mutex
	count int
	all   []*job
	// over is set once the assistant app is gone, and nothing starts after it.
	over bool
}

func newJobs(log *protocol.Log, patience time.Duration) *jobs {
	return &jobs{log: log, patience: patience, slot: make(chan struct{}, 1)}
}

// job runs work beside the call and waits for it. Work done in time is the
// answer of the call itself. Otherwise the answer is the job, still running.
// all is every diagnosis the work may make.
func (c *call) job(ctx context.Context, all []asked, do work) (any, error) {
	limit := time.After(c.jobs.patience)
	select {
	case c.jobs.slot <- struct{}{}:
	case <-limit:
		return nil, fmt.Errorf("another diagnosis is still running (%s). Wait for it with job_status, or end it with stop_job", c.jobs.current())
	case <-ctx.Done():
		return nil, errCancelled
	}
	j, err := c.start(ctx, all, do)
	if err != nil {
		<-c.jobs.slot
		return nil, fmt.Errorf("%w. Nothing was done", err)
	}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		select {
		case <-j.done:
			return j.result, j.err
		case <-limit:
			return c.about(j), nil
		case <-ctx.Done():
			j.cancel(errCancelled)
			<-j.done
			return nil, errCancelled
		case <-tick.C:
			c.tell(j.far())
		}
	}
}

// start puts work on a goroutine of its own, which ends with the connection
// rather than with the call that asked for it, and watches that it stays
// allowed. It asks once more before it begins: the wait for the slot may have
// been long, and the person may have said no meanwhile.
func (c *call) start(ctx context.Context, all []asked, do work) (*job, error) {
	if !c.still(all) {
		return nil, errForbidden
	}
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	j := &job{tool: c.tool.Name, masked: c.allowed.Redact, started: time.Now(), cancel: cancel, done: make(chan struct{})}
	if !c.jobs.add(j) {
		cancel(nil)
		return nil, errGone
	}
	go c.jobs.run(ctx, j, do)
	go func() {
		tick := time.NewTicker(lookEvery)
		defer tick.Stop()
		for j.running(tick.C) {
			if !c.still(all) {
				j.cancel(errForbidden)
				return
			}
		}
	}()
	return j, nil
}

// run does the work of a job, and gives the slot back once it ended.
func (js *jobs) run(ctx context.Context, j *job, do work) {
	result, err := guarded(ctx, js.log, j.tool, do, j.tell)
	if why := context.Cause(ctx); err != nil && why != nil {
		// Why it was stopped, before what stopping it looked like from inside.
		err = why
		if errors.Is(why, errStopped) || errors.Is(why, errCancelled) {
			err = fmt.Errorf("%w. Reports finished before that are kept, and list_reports names them", why)
		}
	}
	j.mu.Lock()
	j.result, j.err, j.took = result, err, time.Since(j.started)
	j.mu.Unlock()
	close(j.done)
	j.cancel(nil)
	// Reading a report leaves memory behind that the next question does not
	// need, and the server stays for as long as the app is open.
	debug.FreeOSMemory()
	<-js.slot
}

// guarded runs work so that a fault in it ends the job and not the server.
func guarded(ctx context.Context, log *protocol.Log, tool string, do work, tell protocol.Progress) (result any, err error) {
	defer func() {
		if fault := recover(); fault != nil {
			log.Say("%s: failed: %v\n%s", tool, fault, debug.Stack())
			result, err = nil, errPanicked
		}
	}()
	return do(ctx, tell)
}

// add takes a job in, unless the assistant app is gone.
func (js *jobs) add(j *job) bool {
	js.mu.Lock()
	defer js.mu.Unlock()
	if js.over {
		return false
	}
	js.count++
	j.id = fmt.Sprintf("j%d", js.count)
	js.all = append(js.all, j)
	if len(js.all) > keptJobs {
		// Only the newest can be running, so what goes has ended.
		js.all = js.all[1:]
	}
	return true
}

// end stops every job, because the assistant app is gone.
func (js *jobs) end() {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.over = true
	for _, j := range js.all {
		j.cancel(errGone)
	}
}

// settle waits for the job that was stopped to end, but no longer than within.
// Whoever holds the slot is the only job there can be.
func (js *jobs) settle(within time.Duration) {
	select {
	case js.slot <- struct{}{}:
	case <-time.After(within):
	}
}

// list is every job of the connection, the oldest first.
func (js *jobs) list() []*job {
	js.mu.Lock()
	defer js.mu.Unlock()
	return slices.Clone(js.all)
}

func (js *jobs) current() string {
	all := js.list()
	if len(all) == 0 {
		return "none"
	}
	last := all[len(all)-1]
	return last.id + ", " + last.tool
}

func (js *jobs) find(id string) (*job, error) {
	all := js.list()
	known := make([]string, len(all))
	for i, j := range all {
		if j.id == id {
			return j, nil
		}
		known[i] = j.id
	}
	return nil, fmt.Errorf("there is no job %q. The jobs of this connection: %s", protocol.Clean(id, 20), orNone(known))
}

type jobInput struct {
	Job string `json:"job" says:"The id of the job, such as j1. Left out, every job of this connection is listed."`
}

type stopInput struct {
	Job string `json:"job" need:"" says:"The id of the job to stop, such as j1."`
}

// Jobs is every job of a connection.
type Jobs struct {
	Jobs []JobAnswer `json:"jobs"`
}

func jobStatus(ctx context.Context, c *call, in jobInput) (any, error) {
	if in.Job == "" {
		out := Jobs{Jobs: []JobAnswer{}}
		for _, j := range c.jobs.list() {
			a := c.about(j)
			a.Result = nil
			out.Jobs = append(out.Jobs, a)
		}
		return out, nil
	}
	j, err := c.jobs.find(in.Job)
	if err != nil {
		return nil, err
	}
	return c.followed(ctx, j)
}

// followed waits for a job like the call that started it, so a model that asks
// in a loop asks three times a minute and not thirty. The wait is long enough
// for the person to change their mind, so what they allow is asked once more.
func (c *call) followed(ctx context.Context, j *job) (any, error) {
	select {
	case <-j.done:
	case <-time.After(c.jobs.patience):
	case <-ctx.Done():
	}
	if err := c.mayRun(); err != nil {
		return nil, err
	}
	return c.about(j), nil
}

func stopJob(ctx context.Context, c *call, in stopInput) (any, error) {
	j, err := c.jobs.find(in.Job)
	if err != nil {
		return nil, err
	}
	j.cancel(errStopped)
	return c.followed(ctx, j)
}

const (
	// keptReports and keptBytes bound the reports one connection can still read.
	// A report is about 60 kB, so it is the number that is met.
	keptReports = 30
	keptBytes   = 64 << 20
)

// shelf is the reports of one connection, in memory only: a report nobody asked
// to save is gone with the server, as it is with the window.
type shelf struct {
	mu    sync.Mutex
	count int
	all   []kept
}

// put keeps a report and names it. The oldest go when there is no room.
func (s *shelf) put(k kept) kept {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count++
	k.id = fmt.Sprintf("r%d", s.count)
	s.all = append(s.all, k)
	size := 0
	for i := len(s.all) - 1; i >= 0; i-- {
		size += len(s.all[i].raw)
		if i < len(s.all)-1 && (size > keptBytes || len(s.all)-i > keptReports) {
			s.all = slices.Clone(s.all[i+1:])
			break
		}
	}
	return k
}

// list is every kept report, the oldest first.
func (s *shelf) list() []kept {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.all)
}

func orNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}
