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
func checkVariables(set map[string]string) error {
	names := settable()
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if why := notForAssistants[name]; why != "" {
			return fmt.Errorf("with_variables cannot set %s, because %s", name, why)
		}
		if !slices.Contains(names, name) {
			return fmt.Errorf("with_variables cannot set %q. It takes: %s", protocol.Clean(name, 60), strings.Join(names, ", "))
		}
		if err := checkValue(set[name]); err != nil {
			return fmt.Errorf("with_variables sets %s to a value that is not taken: %w", name, err)
		}
	}
	return nil
}

func checkValue(value string) error {
	switch {
	case len(value) > longestVariable:
		return fmt.Errorf("it is longer than %d characters", longestVariable)
	case strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return errors.New("it holds a character that cannot be typed, such as a line break")
	case leavesThisComputer(value):
		return errors.New("it names a file on another computer. Reading it would sign in there as the person. Copy the file here and name the copy")
	}
	return nil
}

// proxiesIn are the hosts of the proxies the variables name, which the run
// connects to beside the address it is about.
func (c *call) proxiesIn(set map[string]string) []string {
	var hosts []string
	for _, name := range machine.ProxyVariables() {
		if host, named := c.Proxy(set[name]); named && !strings.EqualFold(name, "NO_PROXY") {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// trusts are the variables of a run that may change which authorities a program
// of this computer trusts: every one but those that name a proxy, so a variable
// added to the report counts until somebody says otherwise.
func (a asked) trusts() []string {
	return slices.DeleteFunc(a.names(), func(name string) bool { return slices.Contains(machine.ProxyVariables(), name) })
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
