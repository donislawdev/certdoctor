package protocol

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"sync"
	"time"
)

// WHAT IS READ FROM THE APP AND THE CALLS IT STARTS, ONE FILE (ADR195). It is
// one of the three files of the server that hold concurrency: a goroutine reads
// the input, because a read from standard input cannot be called back, and every
// tool call has one of its own, because a diagnosis takes seconds and a cancel
// has to be heard meanwhile. sending.go holds the half that writes.

const (
	// mostCalls is how many tool calls are taken before the first is answered.
	// Most of them wait - for a diagnosis, or for their turn to run one - so
	// there is room for a call that stops the one they wait for.
	mostCalls = 16
	// answersWithin is how long the calls still running get to answer once the
	// client closed our input. Short, because a client that closes it to stop
	// us ends the process soon after - Claude Code on Windows after 300 ms,
	// measured 2026-12-22 in TestingFilesGenerator - and a run has to be
	// stopped before that.
	answersWithin = 150 * time.Millisecond
	// stopsWithin is how long those calls then get to stop.
	stopsWithin = 5 * time.Second
	// leavesWithin is how long the last answers then get to be read.
	leavesWithin = time.Second
)

// running is the tool calls that have not been answered yet.
type running struct {
	mu    sync.Mutex
	calls map[id]context.CancelFunc
	all   sync.WaitGroup
}

// inUse is whether an id belongs to a call that is still running.
func (r *running) inUse(i id) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, used := r.calls[i]
	return used
}

// start runs one call on a goroutine of its own, and reports whether there was
// room for it. The id stays taken until do returned, which is after its answer
// was handed over - until then it is still in use and the call still counts.
func (r *running) start(ctx context.Context, i id, do func(context.Context)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) >= mostCalls {
		return false
	}
	ctx, cancel := context.WithCancel(ctx)
	r.calls[i] = cancel
	r.all.Go(func() {
		defer func() {
			cancel()
			r.mu.Lock()
			delete(r.calls, i)
			r.mu.Unlock()
		}()
		do(ctx)
	})
	return true
}

// cancel stops one call, and reports whether there was one.
func (r *running) cancel(i id) bool {
	r.mu.Lock()
	stop := r.calls[i]
	r.mu.Unlock()
	if stop != nil {
		stop()
	}
	return stop != nil
}

// settle waits for the calls still running, for at most the time given.
func (r *running) settle(within time.Duration) {
	done := make(chan struct{})
	go func() { r.all.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(within):
	}
}

// Serve answers what comes in on in until it ends, ctx does, or nobody reads
// the answers any more.
func Serve(ctx context.Context, host Host, in io.Reader, out io.Writer, log *Log) {
	s := &server{host: host, out: newOutbox(out, waitingAnswers, waitingBytes), log: log,
		budget: budget{left: burst, last: time.Now()}, running: running{calls: map[id]context.CancelFunc{}}}
	calls, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	reading, enough := context.WithCancel(ctx)
	defer enough()
	incoming := make(chan input)
	go feed(reading, in, incoming)
	for s.next(ctx, calls, incoming) {
		// next does the work and says when there is no more of it.
	}
	if ctx.Err() == nil && !s.out.unread() {
		s.running.settle(answersWithin)
	}
	stop()
	host.Ended()
	s.running.settle(stopsWithin)
	s.out.end(leavesWithin)
	log.Say("connection closed")
}

// input is one line of the client.
type input struct {
	line    []byte
	tooLong bool
}

// feed hands over what the client sends, line by line. It is left waiting on the
// input when ctx ends first: the process ends then, and nothing else frees a
// read from standard input on every system.
func feed(ctx context.Context, in io.Reader, to chan<- input) {
	defer close(to)
	l := lines{in: bufio.NewReaderSize(in, 64<<10)}
	for {
		line, tooLong, err := l.next()
		if err != nil {
			return
		}
		select {
		case to <- input{line, tooLong}:
		case <-ctx.Done():
			return
		}
	}
}

// next takes one line, and reports whether to go on. The calls it starts run
// under calls, which outlives ctx by the time they get to stop.
func (s *server) next(ctx, calls context.Context, incoming <-chan input) bool {
	select {
	case <-ctx.Done():
		return false
	case <-s.out.broken:
		s.log.Say("the assistant app stopped reading the answers, so the connection ends")
		return false
	case got, more := <-incoming:
		switch {
		case !more:
			return false
		case got.tooLong:
			s.refuseLine("", errorf(codeInvalidRequest, "a message longer than %d bytes is not read", longestLine))
		case len(bytes.TrimSpace(got.line)) > 0:
			s.take(calls, got.line)
		}
		return true
	}
}
