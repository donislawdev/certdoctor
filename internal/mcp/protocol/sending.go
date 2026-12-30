package protocol

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// WHAT IS WRITTEN TO THE APP, ONE FILE (ADR195). It is one of the three files of
// the server that hold concurrency, and it holds the half that writes: the
// answers, the log, and the reports on how far a call is. serving.go holds the
// half that reads.

const (
	// waitingAnswers is how many messages may wait for a client that reads them
	// slowly, and waitingBytes how much of them. A client that lets more pile
	// up has stopped reading.
	waitingAnswers = 1000
	waitingBytes   = 64 << 20
	// waitingLines and waitingLog are the same for the log.
	waitingLines = 1000
	waitingLog   = 4 << 20
	// progressGap is the least time between two reports about one call.
	progressGap = 500 * time.Millisecond
)

// outbox is a stream with a goroutine of its own that writes to it, a line at a
// time. Whoever has a line hands it over and goes on.
//
// A pipe holds a few hundred lines, and a write to a full one waits until the
// other side reads, which an app may do late or never. Written where the
// requests are read, that wait would stop the server from hearing anything, a
// cancel and the end of the connection included.
type outbox struct {
	lines chan []byte
	// broken is closed once nobody reads what is written here.
	broken  chan struct{}
	breaks  sync.Once
	written chan struct{}

	mu   sync.Mutex
	most int
	held int
	over bool
}

// newOutbox starts one that holds at most room lines, and at most bytes of
// them, that nobody has read yet.
func newOutbox(to io.Writer, room, bytes int) *outbox {
	b := &outbox{lines: make(chan []byte, room), broken: make(chan struct{}), written: make(chan struct{}), most: bytes}
	go b.write(to)
	return b
}

func (b *outbox) write(to io.Writer) {
	defer close(b.written)
	for line := range b.lines {
		if _, err := to.Write(line); err != nil {
			b.giveUp()
			return
		}
		b.mu.Lock()
		b.held -= len(line)
		b.mu.Unlock()
	}
}

func (b *outbox) giveUp() { b.breaks.Do(func() { close(b.broken) }) }

// unread is whether the other side stopped reading.
func (b *outbox) unread() bool {
	select {
	case <-b.broken:
		return true
	default:
		return false
	}
}

// put hands a line over, and reports whether there was room for it. There is
// none after end. A line larger than all the room is taken when nothing else
// waits, so one long answer is sent and never mistaken for an app that does
// not read.
func (b *outbox) put(line []byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.over || b.held > 0 && b.held+len(line) > b.most {
		return false
	}
	select {
	case b.lines <- line:
		b.held += len(line)
		return true
	default:
		return false
	}
}

// crowded is more than half of the room taken.
func (b *outbox) crowded() bool { return len(b.lines) > cap(b.lines)/2 }

// end takes no more lines and waits for the ones it has to be written, for at
// most the time given. A write nobody reads cannot be called back, so its
// goroutine is left to end with the process.
func (b *outbox) end(within time.Duration) {
	b.mu.Lock()
	if !b.over {
		b.over = true
		close(b.lines)
	}
	b.mu.Unlock()
	select {
	case <-b.written:
	case <-time.After(within):
	}
}

// Log is the record of what an assistant asked for, a line a request. Clients
// keep the standard error of a server in a file of their own, and that file is
// where a person looks to see what was done in their name.
//
// It holds names of tools, how long they took and the sentences of refusals,
// and never what a tool was handed: a token pasted for reading, or a proxy
// address with a password in it, would otherwise stay in that file (inviolable
// rule 17).
//
// The specification lets a client never read that stream, so a line that finds
// no room is counted, and the count is written once there is some.
type Log struct {
	out  *outbox
	name string

	mu      sync.Mutex
	dropped int
}

// NewLog starts a log on w whose lines begin with name. A client that closed
// the stream loses its log and nothing else.
func NewLog(w io.Writer, name string) *Log {
	return &Log{out: newOutbox(w, waitingLines, waitingLog), name: name}
}

// Say writes one line.
func (l *Log) Say(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dropped > 0 && l.out.put(l.stamped("%d log lines were dropped, because the assistant app was not reading this log", l.dropped)) {
		l.dropped = 0
	}
	if !l.out.put(l.stamped(format, args...)) {
		l.dropped++
	}
}

// End writes what was said so far, for at most the time given, and lets the log
// go. A call that did not stop in time may still say something afterwards, and
// that is dropped.
func (l *Log) End(within time.Duration) { l.out.end(within) }

func (l *Log) stamped(format string, args ...any) []byte {
	return fmt.Appendf(nil, "%s %s: %s\n", time.Now().Format("15:04:05"), l.name, fmt.Sprintf(format, args...))
}

// reporter sends notifications/progress for a request that asked for them: at
// most one every progressGap, only ever rising, and none once the answer is on
// its way.
type reporter struct {
	send  func(object)
	token id

	mu   sync.Mutex
	at   time.Time
	most float64
	over bool
}

func newReporter(send func(object), p params) *reporter {
	r := &reporter{send: send, most: -1}
	if meta, ok := p.meta(); ok {
		r.token = readID(meta["progressToken"])
	}
	return r
}

func (r *reporter) tell(done, total float64, note string) {
	if r.token == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over || done <= r.most || time.Since(r.at) < progressGap {
		return
	}
	r.at, r.most = time.Now(), done
	report := object{"progressToken": r.token, "progress": done}
	if total > 0 {
		report["total"] = total
	}
	if note != "" {
		report["message"] = note
	}
	r.send(object{"jsonrpc": "2.0", "method": "notifications/progress", "params": report})
}

func (r *reporter) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.over = true
}
