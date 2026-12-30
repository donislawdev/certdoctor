package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	newest = "2026-07-28"
	older  = "2025-11-25"
	// meta is the metadata a modern request carries.
	meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + newest + `","io.modelcontextprotocol/clientCapabilities":{}}`
)

// held is a stream two goroutines may use at once.
type held struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (h *held) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.text.Write(p)
}

func (h *held) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.text.String()
}

// served is what the tests serve: a tool for each way a call can end.
func served(ended func()) Host {
	tool := func(name string) Tool { return Tool{Name: name, Title: name, Input: object{"type": "object"}} }
	return Host{
		Name: "a-server", Title: "A server", Version: "1.2.3", Instructions: "read me",
		Tools:   []Tool{tool("echo"), tool("refuse"), tool("break"), tool("wait"), tool("count"), tool("hidden")},
		Prompts: []Prompt{{Name: "greet", Description: "greets", Arguments: []PromptArgument{{Name: "who"}}}},
		Ended:   ended,
		Say: func(_ string, arguments map[string]string) (string, error) {
			if arguments["who"] == "" {
				return "", errors.New("who is missing")
			}
			return "hello " + arguments["who"], nil
		},
		Call: func(ctx context.Context, name string, arguments jsontext.Value, progress Progress) Result {
			switch name {
			case "refuse":
				return Result{Refused: "not allowed"}
			case "break":
				panic("on purpose")
			case "wait":
				<-ctx.Done()
				return Result{JSON: []byte(`{}`)}
			case "count":
				for i := range 5 {
					progress(float64(i), 5, "a step")
				}
				progress(2, 5, "back")
				return Result{JSON: []byte(`{}`)}
			case "hidden":
				return Result{JSON: []byte("{\"name\":\"a\u202e\u200b\U000E0049\u0105\u3164\u2800\u034f\"}")}
			}
			return Result{JSON: arguments}
		},
	}
}

// conversation is one connection to a server of the tests.
type conversation struct {
	t       *testing.T
	in      io.WriteCloser
	answers chan map[string]any
	log     *held
	ended   chan struct{}
	old     bool
	last    int
}

func open(t *testing.T) *conversation {
	t.Helper()
	in, toServer := io.Pipe()
	fromServer, out := io.Pipe()
	c := &conversation{t: t, in: toServer, answers: make(chan map[string]any, 2000), log: &held{}, ended: make(chan struct{})}
	go func() {
		defer close(c.ended)
		log := NewLog(c.log, "the server")
		Serve(context.Background(), served(func() { log.Say("the calls are stopped") }), in, out, log)
		log.End(time.Second)
		_ = out.Close()
	}()
	go func() {
		defer close(c.answers)
		for lines := bufio.NewScanner(fromServer); lines.Scan(); {
			var m map[string]any
			if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
				t.Errorf("the server wrote %q: %v", lines.Text(), err)
			}
			c.answers <- m
		}
	}()
	t.Cleanup(c.close)
	return c
}

func (c *conversation) close() {
	_ = c.in.Close()
	select {
	case <-c.ended:
	case <-time.After(20 * time.Second):
		c.t.Error("the server is still there after its input ended")
	}
}

// logged waits for the log to say something. It has a goroutine of its own, so an
// answer may be read before the line about it is written.
func (c *conversation) logged(says string) bool {
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if strings.Contains(c.log.String(), says) {
			return true
		}
	}
	return false
}

func (c *conversation) raw(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

func (c *conversation) next() map[string]any {
	c.t.Helper()
	select {
	case m, more := <-c.answers:
		if !more {
			c.t.Fatal("the server closed its output")
		}
		return m
	case <-time.After(20 * time.Second):
		c.t.Fatalf("no answer. The log:\n%s", c.log)
	}
	return nil
}

// ask sends one request the way the connection speaks, and gives its result or
// its error.
func (c *conversation) ask(method, params string) (result, bad map[string]any) {
	c.t.Helper()
	if !c.old {
		params = strings.TrimSuffix(meta+","+params, ",")
	}
	c.last++
	c.raw(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s}}`, c.last, method, params))
	m := c.next()
	if m["id"] != float64(c.last) {
		c.t.Fatalf("%s: the answer to %d came as %v", method, c.last, m)
	}
	result, _ = m["result"].(map[string]any)
	bad, _ = m["error"].(map[string]any)
	return result, bad
}

func textIn(result map[string]any) string {
	content, _ := result["content"].([]any)
	if len(content) != 1 {
		return ""
	}
	part, _ := content[0].(map[string]any)
	text, _ := part["text"].(string)
	return text
}

// TestBothGenerationsOfTheProtocolAreSpoken walks the two ways an app opens a
// conversation: naming the version in every request, or agreeing on one first.
func TestBothGenerationsOfTheProtocolAreSpoken(t *testing.T) {
	c := open(t)
	found, bad := c.ask("server/discover", "")
	versions, _ := found["supportedVersions"].([]any)
	if bad != nil || !slices.Contains(versions, any(newest)) || !slices.Contains(versions, any(older)) {
		t.Fatalf("server/discover: %v %v", found, bad)
	}
	if found["resultType"] != "complete" || found["_meta"] == nil || found["ttlMs"] == nil || found["instructions"] != "read me" {
		t.Errorf("an answer of %s carries its type, the server and how long it keeps: %v", newest, found)
	}
	if echoed, _ := c.ask("tools/call", `"name":"echo","arguments":{"a":1}`); textIn(echoed) != `{"a":1}` || echoed["ttlMs"] != nil {
		t.Errorf("a modern call answered %v", echoed)
	}
	if _, bad := c.ask("ping", ""); bad != nil {
		t.Error(bad)
	}

	o := open(t)
	o.old = true
	if _, bad := o.ask("tools/list", ""); bad == nil || !strings.Contains(fmt.Sprint(bad["message"]), "initialize") {
		t.Errorf("a request before the handshake has to be told of it: %v", bad)
	}
	if _, bad := o.ask("ping", ""); bad != nil {
		t.Errorf("a ping before the handshake was refused: %v", bad)
	}
	for asked, want := range map[string]string{"2025-06-18": "2025-06-18", older: older, "2024-11-05": older, "2099-01-01": older} {
		agreed, bad := o.ask("initialize", `"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"tests","version":"7"}`)
		if bad != nil || agreed["protocolVersion"] != want || agreed["resultType"] != nil {
			t.Errorf("initialize with %s: %v %v, want %s", asked, agreed, bad, want)
		}
	}
	o.raw(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if echoed, _ := o.ask("tools/call", `"name":"echo"`); textIn(echoed) != `{}` || echoed["_meta"] != nil {
		t.Errorf("a legacy call without arguments answered %v", echoed)
	}
	if !strings.Contains(o.log.String(), "client: tests 7") {
		t.Errorf("the log does not name the client:\n%s", o.log)
	}
}

// TestAVersionNobodyKnowsIsRefusedWithTheOnesThereAre - the one error that
// carries data, which a client retries with.
func TestAVersionNobodyKnowsIsRefusedWithTheOnesThereAre(t *testing.T) {
	c := open(t)
	c.old = true
	for wrong, says := range map[string]string{
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2099-01-01","io.modelcontextprotocol/clientCapabilities":{}}`: "not supported",
		`"_meta":{"io.modelcontextprotocol/protocolVersion":7}`:                                                            "as a string",
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"` + newest + `"}`:                                             "clientCapabilities",
		`"_meta":7`: "is missing",
	} {
		_, bad := c.ask("tools/list", wrong)
		if bad == nil || !strings.Contains(fmt.Sprint(bad["message"]), says) {
			t.Errorf("%s: %v, want a refusal saying %q", wrong, bad, says)
		}
		if says == "not supported" && !strings.Contains(fmt.Sprint(bad["data"]), newest) {
			t.Errorf("the refusal does not name what is supported: %v", bad)
		}
	}
	if _, bad := c.ask("initialize", `"protocolVersion":7`); bad == nil {
		t.Error("initialize without a version was served")
	}
}

// TestABrokenMessageIsAnsweredAndTheNextOneServed sends what a broken or a
// hostile client would. Each line gets an answer that says what is wrong, and
// the next one is served as if nothing had happened.
func TestABrokenMessageIsAnsweredAndTheNextOneServed(t *testing.T) {
	for what, line := range map[string]string{
		"not JSON":              `{"jsonrpc":`,
		"something after it":    `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		"a list of requests":    `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"a bare number":         `7`,
		"no method":             `{"jsonrpc":"2.0","id":1}`,
		"a method as a number":  `{"jsonrpc":"2.0","id":1,"method":7}`,
		"another version":       `{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		"a version as a number": `{"jsonrpc":2.0,"id":1,"method":"ping"}`,
		"a key twice":           `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`,
		"an id that is a list":  `{"jsonrpc":"2.0","id":[1],"method":"ping"}`,
		"an id of null":         `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		"an id of a fraction":   `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		"an id without end":     `{"jsonrpc":"2.0","id":"` + strings.Repeat("a", longestID) + `","method":"ping"}`,
		"params as a list":      `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}`,
		"no such method":        `{"jsonrpc":"2.0","id":1,"method":"files/delete","params":{` + meta + `}}`,
		"no such tool":          `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_shell",` + meta + `}}`,
		"no such prompt":        `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"x",` + meta + `}}`,
		"a blank as a number":   `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greet","arguments":{"who":7},` + meta + `}}`,
		"a blank left out":      `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greet",` + meta + `}}`,
		"a page of the list":    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"2",` + meta + `}}`,
		"text that is not text": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\xfe\"}",
		"nested without end":    `{"jsonrpc":"2.0","id":1,"method":"ping","params":` + strings.Repeat(`{"a":`, 5000) + "1" + strings.Repeat("}", 5000) + "}",
		"longer than any call":  `{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("a", longestLine) + `"}`,
	} {
		t.Run(what, func(t *testing.T) {
			c := open(t)
			c.raw(line)
			m := c.next()
			if bad, _ := m["error"].(map[string]any); bad == nil || bad["message"] == "" || bad["code"] == nil {
				t.Errorf("answered with %.200v and not with what is wrong", m)
			}
			if _, bad := c.ask("ping", ""); bad != nil {
				t.Errorf("the next request was not served: %v", bad)
			}
		})
	}
	// The canary for the version: the same text spelled with an escape is the
	// same text, so this one is served.
	c := open(t)
	c.raw(`{"jsonrpc":"2` + "\\" + `u002e0","id":"escaped","method":"ping","params":{` + meta + `}}`)
	if m := c.next(); m["id"] != "escaped" || m["error"] != nil {
		t.Errorf("a version written with an escape: %v", m)
	}
}

// TestACallEndsTheWayItsToolDid - an answer, a refusal the model can read, a
// fault that ends the call and not the server, and a prompt filled in.
func TestACallEndsTheWayItsToolDid(t *testing.T) {
	c := open(t)
	if refused, _ := c.ask("tools/call", `"name":"refuse"`); refused["isError"] != true || textIn(refused) != "not allowed" {
		t.Errorf("a refusal answered %v", refused)
	}
	if _, bad := c.ask("tools/call", `"name":"break"`); bad == nil || bad["code"] != float64(codeInternal) {
		t.Errorf("a tool that broke answered %v", bad)
	}
	if !c.logged("failed: on purpose") {
		t.Errorf("the log does not say what broke:\n%s", c.log)
	}
	hidden, _ := c.ask("tools/call", `"name":"hidden"`)
	if text := textIn(hidden); text != `{"name":"a\u202e\u200b\udb40\udc49`+"\u0105"+`\u3164\u2800\u034f"}` {
		t.Errorf("characters no screen shows reached the model as %+q", text)
	}
	greeting, _ := c.ask("prompts/get", `"name":"greet","arguments":{"who":"you"}`)
	if !strings.Contains(fmt.Sprint(greeting["messages"]), "hello you") {
		t.Errorf("the prompt came as %v", greeting)
	}
	if all, _ := c.ask("prompts/list", ""); all["prompts"] == nil {
		t.Errorf("the prompts came as %v", all)
	}
	if all, _ := c.ask("tools/list", `"cursor":null`); all["tools"] == nil {
		t.Errorf("the tools came as %v", all)
	}
}

// TestARunningCallHoldsNothingUp starts calls that never end by themselves. The
// server goes on answering, takes no more than it runs at once, refuses an id
// that is in use, and gives a cancelled call no answer.
func TestARunningCallHoldsNothingUp(t *testing.T) {
	c := open(t)
	wait := func(id string) {
		c.raw(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"wait",` + meta + `}}`)
	}
	for i := range mostCalls {
		wait(fmt.Sprintf(`"w%d"`, i))
	}
	if _, bad := c.ask("ping", ""); bad != nil {
		t.Fatalf("a ping beside running calls: %v", bad)
	}
	// Told as the tool's answer, which a model reads, and not as an error of the
	// protocol, which its app may keep.
	if got, bad := c.ask("tools/call", `"name":"echo"`); bad != nil || got["isError"] != true || !strings.Contains(textIn(got), "already running") {
		t.Errorf("one call more than are taken: %v %v", got, bad)
	}
	wait(`"w0"`)
	if m := c.next(); m["id"] != "w0" || m["error"] == nil {
		t.Errorf("an id in use was taken: %v", m)
	}
	c.raw(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"w0"}}`)
	c.raw(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"nobody"}}`)
	c.raw(`{"jsonrpc":"2.0","id":9,"result":{}}`)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if echoed, _ := c.ask("tools/call", `"name":"echo"`); echoed["isError"] == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the cancelled call still counts. The log:\n%s", c.log)
		}
	}
	c.close()
	for m := range c.answers {
		t.Errorf("a call that was cancelled was answered: %v", m)
	}
	for _, says := range []string{"cancelled by the assistant", "never sent", "the calls are stopped", "connection closed"} {
		if !strings.Contains(c.log.String(), says) {
			t.Errorf("the log does not say %q:\n%s", says, c.log)
		}
	}
}

// TestProgressRisesAndStopsWithTheAnswer - a report is sent only for a request
// that asked, never goes back and never follows the answer.
func TestProgressRisesAndStopsWithTheAnswer(t *testing.T) {
	c := open(t)
	c.raw(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"count","_meta":{"progressToken":"p",` + strings.TrimPrefix(meta, `"_meta":{`) + `}}`)
	m := c.next()
	p, _ := m["params"].(map[string]any)
	if m["method"] != "notifications/progress" || p["progressToken"] != "p" || p["progress"] != 0.0 || p["total"] != 5.0 || p["message"] != "a step" {
		t.Fatalf("the first report came as %v", m)
	}
	if m := c.next(); m["id"] != 1.0 {
		t.Errorf("a second report within %v of the first: %v", progressGap, m)
	}
	c.raw(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"count",` + meta + `}}`)
	if m := c.next(); m["id"] != 2.0 {
		t.Errorf("a report nobody asked for: %v", m)
	}

	var sent []object
	r := newReporter(func(o object) { sent = append(sent, o) }, params{"_meta": jsontext.Value(`{"progressToken":7}`)})
	r.tell(1, 0, "")
	r.at = time.Time{}
	r.tell(1, 0, "")
	r.finish()
	r.tell(2, 0, "")
	if len(sent) != 1 || sent[0]["params"].(object)["total"] != nil {
		t.Errorf("%d reports, want the first alone and without a total it does not know: %v", len(sent), sent)
	}
}

// TestTooManyRequestsAreRefusedUntilTheyStop - the budget, on a clock of the
// test's own.
func TestTooManyRequestsAreRefusedUntilTheyStop(t *testing.T) {
	start := time.Unix(1000, 0)
	b := budget{left: burst, last: start}
	taken := 0
	for b.spend(start) {
		taken++
	}
	if taken != burst {
		t.Errorf("%d requests at once, want %d", taken, burst)
	}
	if b.spend(start.Add(-time.Hour)) {
		t.Error("a clock set back gave requests")
	}
	b.last = start
	if !b.spend(start.Add(time.Second)) || b.left != perSecond-1 {
		t.Errorf("a second later %v are left, want %d", b.left, perSecond-1)
	}
	if b.spend(start.Add(time.Hour)); b.left != burst-1 {
		t.Errorf("an hour later %v are left, want no more than the burst", b.left)
	}

	c := open(t)
	refused := 0
	for range 3 * burst {
		if _, bad := c.ask("ping", ""); bad != nil {
			refused++
		}
	}
	if refused == 0 {
		t.Error("no request of a client stuck in a loop was refused")
	}
	if n := strings.Count(c.log.String(), "too many requests"); !c.logged("too many requests") || n > refused {
		t.Errorf("the log says so %d times for %d refusals", n, refused)
	}
}

// TestAnAppThatStopsReadingDoesNotHoldTheServer gives the server an output
// nobody reads. It has to go on hearing the end of the input, and has to end by
// itself once too many answers wait.
func TestAnAppThatStopsReadingDoesNotHoldTheServer(t *testing.T) {
	serve := func(send func(in io.WriteCloser)) string {
		in, toServer := io.Pipe()
		fromServer, out := io.Pipe()
		defer func() { _ = fromServer.Close() }()
		var said held
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			log := NewLog(&said, "the server")
			Serve(context.Background(), served(func() {}), in, out, log)
			log.End(time.Second)
			_ = in.Close()
		}()
		send(toServer)
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Fatalf("the server is still there. Its log:\n%s", said.String())
		}
		return said.String()
	}
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")
	if log := serve(func(in io.WriteCloser) {
		for range 20 {
			if _, err := in.Write(line); err != nil {
				return
			}
		}
		_ = in.Close()
	}); !strings.Contains(log, "connection closed") {
		t.Errorf("the log of a server whose input ended:\n%s", log)
	}
	if log := serve(func(in io.WriteCloser) {
		for {
			if _, err := in.Write(line); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}); !strings.Contains(log, "stopped reading the answers") {
		t.Errorf("the log does not say why the connection ended:\n%s", log)
	}
}

// TestTheServerEndsWithTheProgram - an interrupt ends the context, and the
// server ends although its input is still open.
func TestTheServerEndsWithTheProgram(t *testing.T) {
	in, _ := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(ctx, served(func() {}), in, io.Discard, NewLog(io.Discard, "the server"))
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the server outlived its context")
	}
}

// TestAnOutboxKeepsNoMoreThanItsRoom counts lines and bytes, takes one line
// larger than all the room when nothing else waits, and takes nothing once it
// ended.
func TestAnOutboxKeepsNoMoreThanItsRoom(t *testing.T) {
	stuck, release := io.Pipe()
	defer func() { _ = stuck.Close() }()
	b := newOutbox(release, 3, 10)
	if !b.put(make([]byte, 50)) {
		t.Error("a long line was refused by an empty outbox")
	}
	if b.put([]byte("a")) {
		t.Error("a line was taken over the bytes there is room for")
	}
	many := newOutbox(release, 3, 1000)
	taken := 0
	for many.put([]byte("a")) && taken < 100 {
		taken++
	}
	if taken < 3 || taken > 4 {
		t.Errorf("%d lines were taken where there is room for 3 and one being written", taken)
	}
	if !many.crowded() {
		t.Error("a full outbox is not crowded")
	}
	many.end(time.Millisecond)
	many.end(time.Millisecond)
	if many.put([]byte("a")) {
		t.Error("a line was taken after the end")
	}
	gone, writer := io.Pipe()
	_ = gone.Close()
	broken := newOutbox(writer, 3, 10)
	broken.put([]byte("a"))
	<-broken.written
	if !broken.unread() {
		t.Error("a stream that takes nothing is not told apart from one that does")
	}
}

// TestTheLogSaysHowMuchOfItIsMissing - a log nobody reads loses lines, and the
// first line written afterwards says how many.
func TestTheLogSaysHowMuchOfItIsMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		l := &Log{out: newOutbox(writer, 2, 1<<20), name: "the server"}
		l.Say("line 0")
		synctest.Wait() // the writer has it, and stands before a reader who is not there
		for i := range 9 {
			l.Say("line %d", i+1)
		}
		if l.dropped != 7 {
			t.Errorf("%d lines were dropped of ten, where one is being written and two wait", l.dropped)
		}
		read := make(chan string)
		go func() {
			all, _ := io.ReadAll(reader)
			read <- string(all)
		}()
		synctest.Wait()
		l.Say("the last")
		l.End(10 * time.Second)
		_ = writer.Close()
		if text := <-read; !strings.Contains(text, "7 log lines were dropped") || !strings.Contains(text, "the server: the last") {
			t.Errorf("the log reads:\n%s", text)
		}
	})
}

// TestCleanKeepsOneLineOfWhatAScreenShows is what a log and an error repeat of
// the other side.
func TestCleanKeepsOneLineOfWhatAScreenShows(t *testing.T) {
	for given, want := range map[string]string{
		"plain":                "plain",
		"two\nlines\tand":      "two lines and",
		"\x1b[31mred\u202e":    "[31mred",
		"a\u3164b\u2800\ufe0f": "ab",
		"0123456789 more":      "0123456789...",
		"\u017c\u00f3\u0142":   "\u017c\u00f3\u0142",
	} {
		if got := Clean(given, 10); got != want && Clean(given, 100) != want {
			t.Errorf("%+q became %+q, want %+q", given, got, want)
		}
	}
}

// TestAnAnswerThatCannotBeWrittenIsAnErrorAndNotSilence - nothing the server
// makes comes here, so the test hands over a value JSON has no spelling for.
func TestAnAnswerThatCannotBeWrittenIsAnErrorAndNotSilence(t *testing.T) {
	line := asLine(object{"a": func() {}})
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil || m["error"] == nil {
		t.Errorf("the line is %q: %v", line, err)
	}
}

// FuzzMessage sends one line of anything and then asks a plain question.
// Whatever the line was, the server answers the question, and every line it
// writes is a message of the protocol in plain ASCII.
func FuzzMessage(f *testing.F) {
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"a","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":"x","method":"tools/list","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greet","arguments":{"who":"5 MB"},` + meta + `}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":[1,2,"\u202e"]},` + meta + `}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"break",` + meta + `}}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\"}", "[]", "\x00", "{", `{"id":null}`,
	} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		line = strings.ReplaceAll(line, "\n", " ")
		if strings.Contains(line, "the question") || strings.Contains(line, "wait") || len(line) > 1<<20 {
			t.Skip()
		}
		const question = `{"jsonrpc":"2.0","id":"the question","method":"ping","params":{` + meta + `}}`
		var out, said held
		log := NewLog(&said, "the server")
		Serve(context.Background(), served(func() {}), strings.NewReader(line+"\n"+question+"\n"), &out, log)
		log.End(time.Second)
		answered := false
		for written := range strings.Lines(out.String()) {
			var m map[string]any
			if err := json.Unmarshal([]byte(written), &m); err != nil || m["jsonrpc"] != "2.0" {
				t.Fatalf("not a message: %q", written)
			}
			if strings.ContainsFunc(written, func(r rune) bool { return r > '~' || r < ' ' && r != '\n' }) {
				t.Fatalf("a character that has to be an escape: %q", written)
			}
			answered = answered || m["id"] == "the question" && m["result"] != nil
		}
		if !answered {
			t.Fatalf("after %q the question got no answer. The log:\n%s", line, said.String())
		}
	})
}
