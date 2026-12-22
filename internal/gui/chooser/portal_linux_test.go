//go:build linux

package chooser

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// The names the portal is reached by, written out from the documentation of
// xdg-desktop-portal rather than read from the client, so a client that
// misspelled one asks a portal that is not there.
const (
	deskPortal   = "org.freedesktop.portal.Desktop"
	deskPath     = "/org/freedesktop/portal/desktop"
	deskChooser  = "org.freedesktop.portal.FileChooser"
	deskRequest  = "org.freedesktop.portal.Request"
	deskPatience = 10 * time.Second
)

// desk stands in for a desktop: a session bus and the portal on it, over a
// socket of the test's own. It is one connection at a time and no bus program,
// so it runs wherever the tests do.
type desk struct {
	// version is the version of the portal's chooser, and zero is a bus with
	// no portal on it.
	version uint32
	// refuses says the portal takes no question, and hangsUp that the bus goes
	// away instead of answering one.
	refuses, hangsUp bool
	// ends is what the request ends with, and nothing leaves it standing.
	ends []any

	// asked is each question as the portal heard it, and left says a client
	// closed its connection.
	asked chan []any
	left  chan bool
}

// stands puts the desk on a socket and names it as the session bus.
func (d *desk) stands(t *testing.T) *desk {
	t.Helper()
	d.asked, d.left = make(chan []any, 4), make(chan bool, 4)
	at := filepath.Join(t.TempDir(), "bus")
	socket, err := net.Listen("unix", at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+at)
	go func() {
		for {
			client, err := socket.Accept()
			if err != nil {
				return
			}
			d.serve(client)
			_ = client.Close()
			d.left <- true
		}
	}()
	return d
}

// serve signs a client in and answers its messages until one of the two goes.
func (d *desk) serve(client net.Conn) {
	from := bufio.NewReader(client)
	if _, err := from.ReadByte(); err != nil {
		return
	}
	for {
		line, err := from.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "BEGIN" {
			break
		}
		answer := "ERROR"
		switch {
		case line == "AUTH":
			answer = "REJECTED EXTERNAL"
		case strings.HasPrefix(line, "AUTH EXTERNAL"):
			answer = "OK 0123456789abcdef0123456789abcdef"
		}
		if _, err := client.Write([]byte(answer + "\r\n")); err != nil {
			return
		}
	}
	listening := false
	for {
		message, err := dbus.DecodeMessage(from)
		if err != nil {
			return
		}
		switch message.Headers[dbus.FieldMember].Value() {
		case "Hello":
			returned(client, message, ":1.1")
		case "AddMatch":
			listening = true
			returned(client, message)
		case "Get":
			d.said(client, message)
		case "OpenFile":
			if d.hangsUp {
				return
			}
			d.opened(client, message, listening)
		}
	}
}

// said answers the one property the portal is asked for, and refuses any other
// name the way a bus without the portal does.
func (d *desk) said(client net.Conn, message *dbus.Message) {
	asked := len(message.Body) == 2 && message.Body[0] == deskChooser && message.Body[1] == "version"
	if d.version == 0 || !asked || !addressed(message, "org.freedesktop.DBus.Properties") {
		declined(client, message)
		return
	}
	returned(client, message, dbus.MakeVariant(d.version))
}

// opened hears a question, says which request it became, and ends it - after
// the answer to a request of somebody else's, which every client on a bus can
// hear.
func (d *desk) opened(client net.Conn, message *dbus.Message, listening bool) {
	if d.refuses || !addressed(message, deskChooser) || len(message.Body) != 3 {
		declined(client, message)
		return
	}
	d.asked <- message.Body
	options, _ := message.Body[2].(map[string]dbus.Variant)
	token, _ := options["handle_token"].Value().(string)
	request := deskPath + "/request/1_1/"
	returned(client, message, dbus.ObjectPath(request+token))
	if d.ends == nil || !listening {
		return
	}
	signalled(client, request+"another", []any{uint32(0), addresses("file:///somebody/elses")})
	signalled(client, request+token, d.ends)
}

// addressed is whether a call was made to the portal, on the interface named.
func addressed(message *dbus.Message, on string) bool {
	return message.Headers[dbus.FieldDestination].Value() == deskPortal &&
		message.Headers[dbus.FieldPath].Value() == dbus.ObjectPath(deskPath) &&
		message.Headers[dbus.FieldInterface].Value() == on
}

// returned, declined and signalled are the three messages a bus sends here.
func returned(client net.Conn, to *dbus.Message, body ...any) {
	sent(client, dbus.TypeMethodReply, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(to.Serial())}, body)
}

func declined(client net.Conn, to *dbus.Message) {
	sent(client, dbus.TypeError, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(to.Serial()),
		dbus.FieldErrorName:   dbus.MakeVariant("org.freedesktop.DBus.Error.ServiceUnknown")}, nil)
}

func signalled(client net.Conn, request string, body []any) {
	sent(client, dbus.TypeSignal, map[dbus.HeaderField]dbus.Variant{
		dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath(request)),
		dbus.FieldInterface: dbus.MakeVariant(deskRequest),
		dbus.FieldMember:    dbus.MakeVariant("Response")}, body)
}

func sent(client net.Conn, kind dbus.Type, headers map[dbus.HeaderField]dbus.Variant, body []any) {
	if len(body) > 0 {
		headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
	}
	message := dbus.Message{Type: kind, Headers: headers, Body: body}
	if message.EncodeTo(client, binary.LittleEndian) != nil {
		_ = client.Close()
	}
}

func addresses(of ...string) map[string]dbus.Variant {
	return map[string]dbus.Variant{"uris": dbus.MakeVariant(of)}
}

// putTo asks one question and gives it ten seconds. A client that waits for
// the wrong thing waits for ever, and nobody waits for a failure that takes
// the whole test's limit to show.
func putTo(t *testing.T, question Question) Answer {
	t.Helper()
	asked, done := context.WithTimeout(context.Background(), deskPatience)
	defer done()
	got := Ask(asked, question)
	if asked.Err() != nil {
		t.Errorf("the question %+v did not end in %s", question, deskPatience)
	}
	return got
}

// TestAFolderIsAskedOfThePortalOfTheDesktop - what the portal hears, and the
// answer to it heard among the answers to other requests.
func TestAFolderIsAskedOfThePortalOfTheDesktop(t *testing.T) {
	d := (&desk{version: 3, ends: []any{uint32(0), addresses("file:///home/jdoe/a+b")}}).stands(t)
	if got := putTo(t, Question{Parent: 42, Title: "The folder to save in", In: "/home/jdoe"}); got != (Answer{Path: "/home/jdoe/a+b"}) {
		t.Errorf("the question ended %+v - a plus in a name stays a plus, and another request's answer is not this one's", got)
	}
	heard := <-d.asked
	if heard[0] != "x11:2a" || heard[1] != "The folder to save in" {
		t.Errorf("the portal was asked over the window %q with the title %q", heard[0], heard[1])
	}
	options := heard[2].(map[string]dbus.Variant)
	if options["directory"].Value() != true || options["modal"].Value() != true {
		t.Errorf("the portal was not asked for a folder, over the window: %v", options)
	}
	if start, _ := options["current_folder"].Value().([]byte); string(start) != "/home/jdoe\x00" {
		t.Errorf("the folder to start in went as %q, want it ending in a zero", start)
	}

	// Asked with neither a window nor a folder, it names neither.
	putTo(t, Question{})
	heard = <-d.asked
	if _, given := heard[2].(map[string]dbus.Variant)["current_folder"]; given || heard[0] != "" {
		t.Errorf("a question with no window and no folder named %q and %v", heard[0], heard[2])
	}
}

// TestEveryAnswerOfThePortalIsRead - a person who changed their mind is told
// apart from a portal that did not ask one, and only a path on this computer
// is a folder. Each question here stood for a minute, unless its row says less.
func TestEveryAnswerOfThePortalIsRead(t *testing.T) {
	nothing := map[string]dbus.Variant{}
	for name, c := range map[string]struct {
		body  []any
		want  Answer
		stood time.Duration
	}{
		"escaped":                    {body: []any{uint32(0), addresses("file:///tmp/a%2Bb%20c")}, want: Answer{Path: "/tmp/a+b c"}},
		"letters past ASCII":         {body: []any{uint32(0), addresses("file:///tmp/%C5%BC")}, want: Answer{Path: "/tmp/\xc5\xbc"}},
		"this computer named":        {body: []any{uint32(0), addresses("file://localhost/tmp/x/")}, want: Answer{Path: "/tmp/x"}},
		"the first of several":       {body: []any{uint32(0), addresses("file:///tmp/a", "file:///tmp/b")}, want: Answer{Path: "/tmp/a"}},
		"another computer":           {body: []any{uint32(0), addresses("file://server/share")}, want: Answer{Unanswered: true}},
		"another scheme":             {body: []any{uint32(0), addresses("sftp://server/x")}, want: Answer{Unanswered: true}},
		"no whole path":              {body: []any{uint32(0), addresses("file:x")}, want: Answer{Unanswered: true}},
		"no address at all":          {body: []any{uint32(0), addresses("%zz")}, want: Answer{Unanswered: true}},
		"chosen and nothing named":   {body: []any{uint32(0), nothing}, want: Answer{}},
		"cancelled":                  {body: []any{uint32(1), nothing}, want: Answer{}},
		"cancelled, with a leftover": {body: []any{uint32(1), addresses("file:///tmp/a")}, want: Answer{}},
		"ended before a person":      {body: []any{uint32(2), nothing}, want: Answer{Unanswered: true}, stood: seenAtLeast - 1},
		"closed by a person":         {body: []any{uint32(2), addresses()}, want: Answer{}, stood: seenAtLeast},
		"too short":                  {body: []any{uint32(0)}, want: Answer{Unanswered: true}},
		"of other types":             {body: []any{"0", addresses("file:///tmp/a")}, want: Answer{Unanswered: true}},
	} {
		if c.stood == 0 {
			c.stood = time.Minute
		}
		if got := answerOf(c.body, c.stood); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// TestAPortalThatDoesNotAskIsUnanswered - every way of not getting to a person,
// each of which sends the window to the toolkit's own folder dialog.
func TestAPortalThatDoesNotAskIsUnanswered(t *testing.T) {
	for name, d := range map[string]*desk{
		"no portal":           {},
		"too old for folders": {version: 2},
		"takes no question":   {version: 3, refuses: true},
		"the bus goes away":   {version: 3, hangsUp: true},
		"ends it on its own":  {version: 3, ends: []any{uint32(2), map[string]dbus.Variant{}}},
	} {
		t.Run(name, func(t *testing.T) {
			d.stands(t)
			if got := putTo(t, Question{}); got != (Answer{Unanswered: true}) {
				t.Errorf("the question ended %+v, want it unanswered", got)
			}
		})
	}
	t.Run("no bus", func(t *testing.T) {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "none"))
		if got := putTo(t, Question{}); got != (Answer{Unanswered: true}) {
			t.Errorf("the question ended %+v, want it unanswered", got)
		}
	})
	t.Run("no socket", func(t *testing.T) {
		// Something listens there, so a client that went would be heard. A port
		// with nobody on it answers the same whether anybody went or not.
		listens, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listens.Close() }()
		port := listens.Addr().(*net.TCPAddr).Port
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "tcp:host=127.0.0.1,port="+strconv.Itoa(port))
		if got := putTo(t, Question{}); got != (Answer{Unanswered: true}) {
			t.Errorf("the question ended %+v, want it unanswered", got)
		}
		_ = listens.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if came, err := listens.Accept(); err == nil {
			_ = came.Close()
			t.Error("a bus over TCP was connected to")
		}
	})
}

// TestLeavingAQuestionLetsGoOfTheBus - Cancel in the window ends the question
// while the desktop's folder window stands, and the connection it was asked
// over closes, which is what the portal puts that window away on.
func TestLeavingAQuestionLetsGoOfTheBus(t *testing.T) {
	d := (&desk{version: 3}).stands(t)
	asked, leave := context.WithCancel(context.Background())
	ended := make(chan Answer, 1)
	go func() { ended <- Ask(asked, Question{}) }()
	<-d.asked
	leave()
	for what, over := range map[string]func() bool{
		"the question":   func() bool { return within(ended) },
		"the connection": func() bool { return within(d.left) },
	} {
		if !over() {
			t.Errorf("%s stands after it was left", what)
		}
	}
}

// within is whether something comes out of c before patience runs out.
func within[T any](c chan T) bool {
	select {
	case <-c:
		return true
	case <-time.After(deskPatience):
		return false
	}
}

// TestThePortalIsAskedOnlyOverASocketOfThisComputer - the address of the bus is
// the desktop's to give, and it can name another computer or a program to
// start. Neither is what the person asked for (inviolable rule 16).
func TestThePortalIsAskedOnlyOverASocketOfThisComputer(t *testing.T) {
	for given, want := range map[string]string{
		"unix:path=/run/bus":                                "unix:path=/run/bus",
		"unix:abstract=/tmp/x,guid=1":                       "unix:abstract=/tmp/x,guid=1",
		"tcp:host=10.0.0.1,port=5;unix:path=/a;unix:dir=/b": "unix:path=/a;unix:dir=/b",
		"tcp:host=10.0.0.1,port=5":                          "",
		"nonce-tcp:host=127.0.0.1":                          "",
		"unixexec:path=/bin/sh":                             "",
	} {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", given)
		if got := sessionBus(); got != want {
			t.Errorf("for %q the bus is %q, want %q", given, got, want)
		}
	}
	// With no address, or one that asks for a bus to be started, the socket a
	// desktop keeps in the person's runtime folder.
	for _, given := range []string{"", "autolaunch:"} {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", given)
		t.Setenv("XDG_RUNTIME_DIR", "/run/a b")
		if got := sessionBus(); got != "unix:path=/run/a%20b/bus" {
			t.Errorf("for %q in a runtime folder the bus is %q", given, got)
		}
		t.Setenv("XDG_RUNTIME_DIR", "")
		if got := sessionBus(); got != "unix:path=/run/user/"+strconv.Itoa(os.Getuid())+"/bus" {
			t.Errorf("for %q with no runtime folder the bus is %q", given, got)
		}
	}
}
