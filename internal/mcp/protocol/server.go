package protocol

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"runtime/debug"
	"slices"
	"time"
)

const (
	// A burst of requests, and how many more a second after it. A model makes a
	// few a minute, so this is only met by a client stuck in a loop.
	burst     = 100
	perSecond = 20
)

// Tool is one tool as the client is told about it.
type Tool struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Input       any    `json:"inputSchema"`
	Hints       Hints  `json:"annotations"`
}

// Hints say what a tool does to the world, for a client that asks the person
// before some calls and not before others.
type Hints struct {
	Title       string `json:"title"`
	ReadOnly    bool   `json:"readOnlyHint"`
	Destructive bool   `json:"destructiveHint"`
	Idempotent  bool   `json:"idempotentHint"`
	OpenWorld   bool   `json:"openWorldHint"`
}

// Prompt is a conversation a person can start by name.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title"`
	Description string           `json:"description"`
	Arguments   []PromptArgument `json:"arguments"`
}

// PromptArgument is one blank in a prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

// Result is what a tool call came to.
type Result struct {
	// JSON is the answer, an object.
	JSON []byte
	// Refused is the sentence for a call that was not done. The model reads it
	// and can put its next call right, which an error of the protocol does not
	// let it do. It goes into the log, so it never repeats a value that may
	// hold a secret.
	Refused string
}

// Progress is told how far a call is.
type Progress func(done, total float64, note string)

// Host is what is served.
type Host struct {
	Name, Title, Version string
	// Instructions tell the model what this server is for.
	Instructions string
	Tools        []Tool
	Prompts      []Prompt

	// Call runs one tool, or refuses it because the person has not allowed it.
	// It is asked for tools of the list only, by several goroutines at once.
	Call func(ctx context.Context, name string, arguments jsontext.Value, progress Progress) Result
	// Say is a prompt with its blanks filled in.
	Say func(name string, arguments map[string]string) (string, error)
	// Ended is told that the client is gone, at the moment the calls still
	// running are stopped.
	Ended func()
}

// server is one connection, from the first line to the end of the input.
type server struct {
	host    Host
	out     *outbox
	log     *Log
	running running

	// Used by the goroutine that takes the lines alone.
	legacy    string
	client    string
	throttled bool
	budget    budget
}

// take answers one line, or starts what will answer it.
func (s *server) take(ctx context.Context, line []byte) {
	m, bad := decode(line)
	if bad != nil {
		s.refuseLine(m.id, bad)
		return
	}
	switch m.kind {
	case response:
		s.log.Say("ignored an answer to a request this server never sent")
	case notification:
		s.noted(m)
	default:
		if !s.spend() {
			s.send(refusal(m.id, errorf(codeBusy, "too many requests: wait a moment and try again"), ""))
			return
		}
		if e := s.serve(ctx, m); e != nil {
			s.log.Say("%s: refused (%d) %s", Clean(m.method, 60), e.Code, Clean(e.Message, 160))
			s.send(refusal(m.id, e, ""))
		}
	}
}

func (s *server) refuseLine(to id, e *Error) {
	if s.spend() {
		s.log.Say("refused a message: %s", Clean(e.Message, 160))
		s.send(refusal(to, e, s.legacy))
	}
}

// send hands a message to the client. It never waits for it to be read.
func (s *server) send(m object) {
	if !s.out.put(asLine(m)) {
		s.out.giveUp()
	}
}

// mention is send for a message the client can do without, so it is left out
// while others wait.
func (s *server) mention(m object) {
	if !s.out.crowded() {
		s.send(m)
	}
}

// budget is how many more requests are answered right now.
type budget struct {
	left float64
	last time.Time
}

// spend takes one request off the budget, and reports whether there was one.
func (b *budget) spend(now time.Time) bool {
	b.left = min(burst, b.left+max(0, now.Sub(b.last).Seconds())*perSecond)
	b.last = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// spend asks the budget, and says so once when it runs out.
func (s *server) spend() bool {
	if s.budget.spend(time.Now()) {
		s.throttled = false
		return true
	}
	if !s.throttled {
		s.throttled = true
		s.log.Say("too many requests: refusing until the client slows down")
	}
	return false
}

// noted acts on a notification. Only a cancel asks for anything.
func (s *server) noted(m message) {
	if m.method == "notifications/cancelled" && s.running.cancel(readID(m.params["requestId"])) {
		s.log.Say("a call was cancelled by the assistant")
	}
}

// version is the one a request is served by.
func (s *server) version(m message) (string, *Error) {
	if m.method == "initialize" {
		return legacyVersion(m.params)
	}
	if wantsModern(m.params) || s.legacy == "" {
		return modernVersion(m.params)
	}
	return s.legacy, nil
}

// serve answers a request, or gives why not.
func (s *server) serve(ctx context.Context, m message) *Error {
	if s.running.inUse(m.id) {
		return errorf(codeInvalidRequest, "this id belongs to a request that has not been answered yet")
	}
	if m.method == "ping" && !wantsModern(m.params) {
		// Before the version is settled, because the legacy rules allow it
		// before initialize.
		s.send(answer(m.id, object{}))
		return nil
	}
	version, bad := s.version(m)
	if bad != nil {
		return bad
	}
	s.meet(m)
	switch m.method {
	case "ping":
		s.send(answer(m.id, complete(object{}, version, s.info(), false)))
		return nil
	case "tools/call":
		return s.call(ctx, m, version)
	}
	result, keeps, bad := s.simple(m, version)
	if bad != nil {
		return bad
	}
	s.log.Say("%s: answered", m.method)
	s.send(answer(m.id, complete(result, version, s.info(), keeps)))
	return nil
}

// meet writes the name of the client into the log, once for each name.
func (s *server) meet(m message) {
	info := m.params["clientInfo"]
	if meta, ok := m.params.meta(); ok && info == nil {
		info = meta[metaClient]
	}
	var client struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if info == nil || json.Unmarshal(info, &client) != nil {
		return
	}
	if name := Clean(client.Name+" "+client.Version, 80); name != s.client {
		s.client = name
		s.log.Say("client: %s", name)
	}
}

// call starts a tool, so a long one never holds up a ping or a cancel.
func (s *server) call(ctx context.Context, m message, version string) *Error {
	name, _ := m.params.text("name")
	if !slices.ContainsFunc(s.host.Tools, func(t Tool) bool { return t.Name == name }) {
		return errorf(codeInvalidParams, "there is no tool %q: tools/list names every tool", Clean(name, 60))
	}
	arguments := m.params["arguments"]
	if !given(arguments) {
		arguments = jsontext.Value("{}")
	}
	if !s.running.start(ctx, m.id, func(ctx context.Context) { s.run(ctx, m, name, arguments, version) }) {
		s.log.Say("%s: not started, %d calls are running", name, mostCalls)
		s.refuse(m, fmt.Sprintf("%d tool calls are already running, so this one was not started. Wait for one to finish and call again.", mostCalls), version)
	}
	return nil
}

// refuse answers a call with why nothing came of it, as the tool's own answer
// and not as an error of the protocol: a model reads the first and an app may
// keep the second to itself.
func (s *server) refuse(m message, why, version string) {
	s.send(answer(m.id, complete(object{"content": said(why), "isError": true}, version, s.info(), false)))
}

// run runs a tool and sends what it came to. A call the client cancelled gets
// no answer, as the specification wants.
func (s *server) run(ctx context.Context, m message, name string, arguments jsontext.Value, version string) {
	started := time.Now()
	report := newReporter(s.mention, m.params)
	result, broken := s.guarded(ctx, name, arguments, report.tell)
	report.finish()
	took := time.Since(started).Milliseconds()
	switch {
	case ctx.Err() != nil:
		s.log.Say("%s: cancelled, nothing sent (%d ms)", name, took)
	case broken:
		s.send(refusal(m.id, errorf(codeInternal, "the tool %s failed inside this program. The log of the server says why", name), ""))
	case result.Refused != "":
		s.log.Say("%s: refused, %s (%d ms)", name, Clean(result.Refused, 160), took)
		s.refuse(m, result.Refused, version)
	default:
		s.log.Say("%s: answered (%d ms)", name, took)
		s.send(answer(m.id, complete(object{"content": said(string(escaped(result.JSON, unseen)))}, version, s.info(), false)))
	}
}

// said is an answer as every client takes one. The specification has a second
// place for the same answer as an object, and it is left out on purpose: an app
// may hand the model both, which doubles what each call costs, and an object
// reaches the model with its unseen characters as they are.
func said(text string) []object { return []object{{"type": "text", "text": text}} }

// guarded runs a tool so that a fault in it ends the call and not the server.
func (s *server) guarded(ctx context.Context, name string, arguments jsontext.Value, tell Progress) (result Result, broken bool) {
	defer func() {
		if fault := recover(); fault != nil {
			broken = true
			s.log.Say("%s: failed: %v\n%s", name, fault, debug.Stack())
		}
	}()
	return s.host.Call(ctx, name, arguments, tell), false
}
