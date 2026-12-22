//go:build linux

package chooser

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// THIS FILE IS ON THE DEPENDENCY GUARD'S externalImportAllowlist, by the
// owner's decision of 2026-12-22, recorded with ADR178.
//
// The question goes to the file chooser portal of the desktop
// (xdg-desktop-portal), which opens GNOME's, KDE's or another desktop's own
// folder window. The client is written here on godbus rather than taken from
// github.com/rymdport/portal, which the toolkit links: read at v0.4.2, its
// chooser decodes the address it is answered with as a query, so a plus in a
// folder's name comes back as a space, and it takes the first signal of any
// kind on a connection it shares with the toolkit as the answer.

// The names of the portal, from its documentation:
// https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html
// and doc-org.freedesktop.portal.Request.html, read 2026-12-22.
const (
	portalName       = "org.freedesktop.portal.Desktop"
	portalPath       = "/org/freedesktop/portal/desktop"
	chooserInterface = "org.freedesktop.portal.FileChooser"
	openFile         = chooserInterface + ".OpenFile"
	requestInterface = "org.freedesktop.portal.Request"
	responseMember   = "Response"
	propertiesGet    = "org.freedesktop.DBus.Properties.Get"
)

// folderVersion is the first version of the portal's chooser that can choose a
// folder. An older one would show files where a folder was asked for.
const folderVersion = 3

// The two ways a person ends the question. Any other number is, by the portal's
// documentation, the question ended in some other way.
const (
	responseChosen    = 0
	responseCancelled = 1
)

// seenAtLeast is how long a folder window has stood before a person can have
// closed it. It tells apart the two things that end a question in some other
// way: a portal that could show no window, which says so at once, and a person
// who closed the window with Escape or its close button, which
// xdg-desktop-portal-gtk reports the same way (src/filechooser.c at 1.15.3,
// GTK_RESPONSE_DELETE_EVENT, seen on Ubuntu 26.04 on 2026-12-22, and changed to
// cancelled on its main branch since). Taking the second for the first would
// answer a person who closed one folder window with another.
const seenAtLeast = time.Second

// errBusGone is why the wait ended when the bus went away before an answer.
var errBusGone = errors.New("the session bus closed the connection")

// Ask puts one question to the portal and waits for its answer, or for asked to
// end - the person pressing Cancel in our window, which closes the desktop's
// folder window too. What it answers then is nobody's, and is not to be used.
//
// It waits for as long as the person takes, and a portal that is not running
// yet can take seconds to start, so it is called off the thread that draws.
//
// Closing the connection is how the folder window is put away: it is the
// question's own, never the one the toolkit shares, and the portal drops the
// requests of a caller that is gone.
func Ask(asked context.Context, question Question) Answer {
	address := sessionBus()
	if address == "" {
		return Answer{Unanswered: true}
	}
	heard, hear := context.WithCancelCause(asked)
	defer hear(nil)
	token := "certdoctor" + rand.Text()
	bus, err := dbus.Dial(address, dbus.WithContext(asked), dbus.WithSignalHandler(ear{token: token, hear: hear}))
	if err != nil {
		return Answer{Unanswered: true}
	}
	defer func() { _ = bus.Close() }()
	if !put(asked, bus, question, token) {
		return Answer{Unanswered: true}
	}
	taken := time.Now()
	<-heard.Done()
	var said answerHeard
	if errors.As(context.Cause(heard), &said) {
		return answerOf(said.body, time.Since(taken))
	}
	return Answer{Unanswered: true}
}

// answerHeard carries the portal's answer out of the goroutine the bus library
// reads signals on, as the reason the wait ended. The first reason a context is
// given stands and the rest are dropped, which is what a question with one
// answer needs, and nothing is shared between the two goroutines.
type answerHeard struct{ body []any }

func (answerHeard) Error() string { return "the portal answered" }

// ear hears the one signal that answers the request token names. The last part
// of a request's path is the token its question was put with, by the portal's
// documentation, so an answer to another request on the same bus is not taken
// for this one's.
type ear struct {
	token string
	hear  context.CancelCauseFunc
}

// DeliverSignal is called by the bus library for each signal that arrives.
func (e ear) DeliverSignal(_, _ string, signal *dbus.Signal) {
	if signal.Name == requestInterface+"."+responseMember && strings.HasSuffix(string(signal.Path), "/"+e.token) {
		e.hear(answerHeard{signal.Body})
	}
}

// Terminate is called by the bus library when the connection has closed.
func (e ear) Terminate() { e.hear(errBusGone) }

// sessionBus is the address of the session bus, cut to the sockets of this
// computer.
//
// The address comes from the desktop, and a bus may also be reached over TCP,
// which would be a connection nobody asked for (inviolable rule 16), or by
// starting a program. So only the unix entries are kept, and an address with
// none is no bus. With no address the socket a desktop keeps in the person's
// runtime folder is tried, and a bus is never started.
func sessionBus() string {
	address := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if address == "" || address == "autolaunch:" {
		folder := os.Getenv("XDG_RUNTIME_DIR")
		if folder == "" {
			folder = "/run/user/" + strconv.Itoa(os.Getuid())
		}
		address = "unix:path=" + dbus.EscapeBusAddressValue(filepath.Join(folder, "bus"))
	}
	var sockets []string
	for _, entry := range strings.Split(address, ";") {
		if strings.HasPrefix(entry, "unix:") {
			sockets = append(sockets, entry)
		}
	}
	return strings.Join(sockets, ";")
}

// put says who the connection is, starts listening for the answer and puts the
// question, in that order, so an answer cannot arrive before anybody listens.
// False when the portal cannot be reached, is too old to choose a folder, or
// takes no question.
func put(asked context.Context, bus *dbus.Conn, question Question, token string) bool {
	if bus.Auth(nil) != nil || bus.Hello() != nil {
		return false
	}
	portal := bus.Object(portalName, portalPath)
	var version dbus.Variant
	if portal.CallWithContext(asked, propertiesGet, 0, chooserInterface, "version").Store(&version) != nil {
		return false
	}
	if number, _ := version.Value().(uint32); number < folderVersion {
		return false
	}
	if bus.AddMatchSignalContext(asked, dbus.WithMatchInterface(requestInterface), dbus.WithMatchMember(responseMember)) != nil {
		return false
	}
	return portal.CallWithContext(asked, openFile, 0, parentOf(question.Parent), question.Title, optionsOf(question, token)).Err == nil
}

// parentOf names an X11 window the way the portal reads it, and no window as
// nothing.
func parentOf(window uintptr) string {
	if window == 0 {
		return ""
	}
	return "x11:" + strconv.FormatUint(uint64(window), 16)
}

// optionsOf is the options a question is put with. The folder to start in goes
// as bytes ending in a zero, since a name on Linux need not be text.
func optionsOf(question Question, token string) map[string]dbus.Variant {
	options := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(token),
		"modal":        dbus.MakeVariant(true),
		"directory":    dbus.MakeVariant(true),
	}
	if question.In != "" {
		options["current_folder"] = dbus.MakeVariant(append([]byte(question.In), 0))
	}
	return options
}

// answerOf reads what a request ended with - how, and what was chosen - after
// it had stood for so long. A body of any other shape is a portal not answering
// as documented.
func answerOf(body []any, stood time.Duration) Answer {
	if len(body) != 2 {
		return Answer{Unanswered: true}
	}
	ended, isNumber := body[0].(uint32)
	results, isResults := body[1].(map[string]dbus.Variant)
	if !isNumber || !isResults || (ended > responseCancelled && stood < seenAtLeast) {
		return Answer{Unanswered: true}
	}
	addresses, _ := results["uris"].Value().([]string)
	if ended != responseChosen || len(addresses) == 0 {
		return Answer{}
	}
	path := pathOf(addresses[0])
	return Answer{Path: path, Unanswered: path == ""}
}

// pathOf is the path a file address names on this computer, or nothing for an
// address that names none: another computer's, or another scheme.
//
// It is read as an address, so %2B is a plus and a plus stays one.
func pathOf(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "file" || (parsed.Host != "" && parsed.Host != "localhost") ||
		!filepath.IsAbs(parsed.Path) {
		return ""
	}
	return filepath.Clean(parsed.Path)
}
