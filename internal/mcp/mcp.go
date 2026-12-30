// Package mcp lets an AI assistant app on this computer use the program through
// the Model Context Protocol: diagnose an address, read the reports, compare
// two of them, decode a certificate or a token, and save what came of it into
// the one folder a person opened (ADR195).
//
// It is a surface like the terminal and the window, and like the window it
// holds no rule of its own about certificates. A diagnosis is the command line
// run as a process of its own, and what an assistant reads is the document that
// run wrote. So a report an assistant reads and one a person reads cannot say
// two things, and a run that breaks ends that process and not the server.
//
// What is its own is who may do what. Nothing is allowed until the person says
// so (internal/assistants), that is read again at every call, and every file is
// a bare name in the folder the person named.
//
// It opens no file, no connection and no process: everything outside comes
// through Connection.
package mcp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// Connection is what one server is started with: the assistant app's two ends
// and the ways out of this package.
type Connection struct {
	// In and Out are the assistant app's end, Log is where a person looks to see
	// what was asked for.
	In       io.Reader
	Out, Log io.Writer

	// Version is this program's, and System the operating system it runs on, as
	// a report names it.
	Version, System string
	// Runtimes are the kinds of programs whose trust stores a diagnosis asks.
	Runtimes []string

	// Allowed is what the person allows at this moment. With an error, nothing.
	Allowed func() (assistants.Permission, error)
	// Run runs the command line with args in a process of its own. input is its
	// standard input, and set the variables this one run is given besides the
	// account's - an empty value takes the variable away.
	Run func(ctx context.Context, args []string, input []byte, set map[string]string) child.Process
	// Host is the host an address is about, spelled as a run would look it up,
	// or why a run would not take the address.
	Host func(address string) (string, error)
	// Proxy is the host of the proxy the value of a variable names, read the way
	// a run reads it, and false when it names none.
	Proxy func(value string) (host string, named bool)
	// Masked is a text without the names of accounts in the paths in it.
	Masked func(text string) string
	// Folder is the disk, as far as this server knows it.
	Folder Folder
}

// Folder is the folder a person opened to assistants. Each function is given it
// as the permission names it, and judges it again before it touches it.
type Folder struct {
	// Names are the files in it, folders and links left out.
	Names func(folder string) ([]string, error)
	// Place is the full path of name in it, and whether nothing is there yet.
	Place func(folder, name string) (path string, vacant bool, err error)
	// Save puts a new file there and answers its path. It never writes over
	// anything.
	Save func(folder, name string, data []byte) (path string, err error)
}

const (
	// answerWithin is how long a call waits for its work. Assistant apps end a
	// call after about a minute, so work that takes longer goes on by itself and
	// the call says how to follow it.
	answerWithin = 20 * time.Second
	// settlesWithin is how long a run still going gets to stop once the
	// assistant app is gone: the time the process it is in is given, and a
	// little for the rest.
	settlesWithin = 5 * time.Second
	// logWithin is how long the last lines of the log get to be written.
	logWithin = time.Second
)

// Serve answers one assistant app until it closes its end or ctx ends.
func Serve(ctx context.Context, con Connection) {
	log := protocol.NewLog(con.Log, assistants.ServerName)
	s := newSession(con, log, answerWithin)
	log.Say("started, version %s", con.Version)
	protocol.Serve(ctx, s.host(), con.In, con.Out, log)
	s.jobs.settle(settlesWithin)
	log.End(logWithin)
}

// session is one connection to one assistant app.
type session struct {
	Connection
	log     *protocol.Log
	jobs    *jobs
	reports *shelf
}

func newSession(con Connection, log *protocol.Log, patience time.Duration) *session {
	con.Run = inTurn(con.Run)
	return &session{Connection: con, log: log, jobs: newJobs(log, patience), reports: &shelf{}}
}

// host is the session as the protocol serves it.
func (s *session) host() protocol.Host {
	offered := tools()
	host := protocol.Host{
		Name: assistants.ServerName, Title: "Cert Doctor", Version: s.Version,
		Instructions: instructions, Prompts: prompts(), Say: say, Ended: s.jobs.end,
		Call: func(ctx context.Context, name string, arguments jsontext.Value, tell protocol.Progress) protocol.Result {
			i := slices.IndexFunc(offered, func(t offer) bool { return t.Name == name })
			return s.answer(ctx, &call{session: s, tool: offered[i], tell: tell}, arguments)
		},
	}
	for _, t := range offered {
		host.Tools = append(host.Tools, t.Tool)
	}
	return host
}

// call is one call of a tool.
type call struct {
	*session
	tool offer
	// allowed is what the person allowed when the call came.
	allowed assistants.Permission
	// unusable is why what they allowed could not be read, for the one tool that
	// answers then too.
	unusable error
	tell     protocol.Progress
}

// answer runs one call and turns what it came to into what the protocol sends.
// It is the one place every call goes through, so what the person allows is
// asked here and nowhere else.
func (s *session) answer(ctx context.Context, c *call, arguments jsontext.Value) protocol.Result {
	if err := c.mayRun(); err != nil {
		return protocol.Result{Refused: c.told(err)}
	}
	data, err := c.tool.run(ctx, c, arguments)
	if err != nil {
		return protocol.Result{Refused: c.told(err)}
	}
	text, err := asJSON(data)
	if err != nil {
		return protocol.Result{Refused: c.told(err)}
	}
	return protocol.Result{JSON: text}
}

// mayRun asks what the person allows now, and answers why this tool may not run
// when it may not.
func (c *call) mayRun() error {
	c.allowed, c.unusable = c.Allowed()
	if refused := c.tool.needs.missing(c.allowed, c.unusable); refused != "" {
		return errors.New(refused)
	}
	return nil
}

// told is an error as this assistant may read it: a sentence, and without the
// name of an account in a path once the person asked for reports without names.
// When what they asked for cannot be read, it is without them too.
func (c *call) told(err error) string {
	if c.allowed.Redact || c.unusable != nil {
		return c.Masked(sentence(err))
	}
	return sentence(err)
}

// asJSON is an answer as JSON, the same one for the same answer.
func asJSON(data any) ([]byte, error) {
	return json.Marshal(data, json.Deterministic(true))
}

// need is what the person has to have allowed for a tool to run.
type need struct{ read, diagnose, folder bool }

// The sentences for a call the person has not allowed. Each is read by a model
// that has to tell a person what to do, so each says the command.
const (
	turnedOff = "The person using this computer has not allowed assistants to use Cert Doctor, so nothing was done. " +
		"Tell them that they can allow it in a terminal: \"certdoctor mcp allow read\" lets you decode certificates and read reports, " +
		"and \"certdoctor mcp allow diagnose\" lets you run diagnoses as well. The window has the same switches under Settings. " +
		"It works from your next call, with nothing to restart."
	mayNotDiagnose = "The person using this computer has not allowed assistants to run diagnoses, so nothing was done. " +
		"Tell them that \"certdoctor mcp allow diagnose\" in a terminal allows it, and that the window has the same switch under Settings. " +
		"It works from your next call."
	noFolder = "No folder is open to assistants, so no file was read or written. " +
		"Tell the person that \"certdoctor mcp allow save --folder <a folder made for reports>\" in a terminal opens one, " +
		"and that the window has the same choice under Settings. It works from your next call."
)

// missing is why the call may not run, or nothing when it may.
func (n need) missing(p assistants.Permission, unusable error) string {
	switch {
	case n == need{}:
		return ""
	case unusable != nil:
		return turnedOff + " " + sentence(unusable)
	case n.read && !p.Read:
		return turnedOff
	case n.diagnose && !p.Diagnose:
		return mayNotDiagnose
	case n.folder && p.Folder == "":
		return noFolder
	}
	return ""
}

// still reports whether work this call started may go on, by what the person
// allows now: nothing it rests on was taken back, the folder it writes into is
// still the one, and each diagnosis it is about could still be asked for.
func (c *call) still(all []asked) bool {
	now, err := c.Allowed()
	if err != nil || c.tool.needs.missing(now, nil) != "" || !now.Within(c.allowed) || c.tool.needs.folder && now.Folder != c.allowed.Folder {
		return false
	}
	return !slices.ContainsFunc(all, func(a asked) bool { return a.beyond(now) != nil })
}
