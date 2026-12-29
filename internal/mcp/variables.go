package mcp

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// THE VARIABLES AN ASSISTANT MAY SET FOR ONE RUN (ADR195). A run starts
// programs of this computer - node, python, java - and hands them its variables,
// so a name is taken only when nobody can make one of those programs do
// something with it beyond trusting another file or taking another proxy.

// longestVariable is the longest value taken. The longest real one is a list
// of hosts that go past the proxy.
const longestVariable = 8 << 10

// notForAssistants are the variables a report reads and an assistant may not
// set, with the reason it is told. Every other variable of the report may be
// set, and a test holds the two to the report's own list.
var notForAssistants = map[string]string{
	"NODE_OPTIONS":            "it can make node run other code",
	"JAVA_TOOL_OPTIONS":       "it can make java run other code",
	"KUBERNETES_SERVICE_HOST": "it says where the computer is rather than how a program is set up",
	"container":               "it says where the computer is rather than how a program is set up",
}

// settable is every variable an assistant may set for a run, in the report's
// order.
func settable() []string {
	return slices.DeleteFunc(machine.Variables(), func(name string) bool { return notForAssistants[name] != "" })
}

// checkVariables refuses a variable that is not one of them and a value that
// would lead the run off this computer without the person's word. A refusal
// names the variable and never its value, which may hold a password.
func (c *call) checkVariables(set map[string]string) error {
	names := settable()
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if why := notForAssistants[name]; why != "" {
			return fmt.Errorf("with_variables cannot set %s, because %s", name, why)
		}
		if !slices.Contains(names, name) {
			return fmt.Errorf("with_variables cannot set %q. It takes: %s", protocol.Clean(name, 60), strings.Join(names, ", "))
		}
		if err := c.checkValue(name, set[name]); err != nil {
			return fmt.Errorf("with_variables sets %s to a value that is not taken: %w", name, err)
		}
	}
	return nil
}

func (c *call) checkValue(name, value string) error {
	switch {
	case len(value) > longestVariable:
		return fmt.Errorf("it is longer than %d characters", longestVariable)
	case strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return errors.New("it holds a character that cannot be typed, such as a line break")
	case leavesThisComputer(value):
		return errors.New("it names a file on another computer. Reading it would sign in there as the person. Copy the file here and name the copy")
	case value == "" || !slices.Contains(machine.ProxyVariables(), name) || strings.EqualFold(name, "NO_PROXY"):
		return nil
	}
	return c.checkProxy(value)
}

// checkProxy holds a proxy to the person's list of hosts, because the run
// connects to it. Whatever the scheme, the host is read as that of an address.
func (c *call) checkProxy(value string) error {
	if len(c.allowed.Hosts) == 0 {
		return nil
	}
	_, server, found := strings.Cut(value, "://")
	if !found {
		server = value
	}
	host, err := c.Host("http://" + server)
	if err != nil {
		return errors.New("it is not the address of a proxy, such as http://proxy.example.com:8080")
	}
	if !c.allowed.Allows(host) {
		return notOnTheList(protocol.Clean(host, 253))
	}
	return nil
}

// leavesThisComputer is whether a value, or one entry of a list of paths in it,
// names something on another computer to Windows: two slashes of either kind at
// the start, or the \?? form of the same. Asked on every system, because no
// file of this one is named that way.
func leavesThisComputer(value string) bool {
	for entry := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ';' || r == ',' || r == '"' || r == '\'' }) {
		entry = strings.ReplaceAll(strings.TrimSpace(entry), `\`, "/")
		if strings.HasPrefix(entry, "//") || strings.HasPrefix(entry, "/??/") {
			return true
		}
	}
	return false
}
