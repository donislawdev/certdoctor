package mcp

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// longestBlank is the longest thing a person can fill a blank with. An address
// is of no use shortened, so a longer one is refused.
const longestBlank = 2000

// conversation is a prompt with the text it stands for. A blank is {name}, and a
// line holding one that was left empty is dropped.
type conversation struct {
	protocol.Prompt
	lines []string
}

// The blank most of them have.
const (
	addressBlank = "address"
	addressSays  = "The whole address, with https:// or http:// at the start"
)

// must and may are a blank a person has to fill in and one they can leave empty.
func must(name, says string) protocol.PromptArgument {
	return protocol.PromptArgument{Name: name, Description: says, Required: true}
}

func may(name, says string) protocol.PromptArgument {
	return protocol.PromptArgument{Name: name, Description: says}
}

// conversations are the prompts, in the order an app lists them.
var conversations = []conversation{
	{protocol.Prompt{
		Name: "why_does_it_not_connect", Title: "Why does my program not connect?",
		Description: "Finds the cause and gives you what to run.",
		Arguments: []protocol.PromptArgument{
			must(addressBlank, addressSays),
			may("program", "The program that fails, such as git, npm or java"),
			may("error", "What the program says"),
		},
	}, []string{
		"A program on this computer cannot connect to {address}.",
		"The program is {program}.",
		"It says: {error}",
		"Diagnose the address with Cert Doctor. Tell me the cause in two sentences a person who does not know TLS understands.",
		"Then show me the commands that repair it for the program I use, say what each one changes and whether it needs administrator rights, and wait until I say that I ran them. After that check again.",
	}},
	{protocol.Prompt{
		Name: "did_it_help", Title: "I ran the command. Did it help?",
		Description: "Makes the last report again and says what changed.",
		Arguments:   []protocol.PromptArgument{},
	}, []string{
		"I ran the command you showed me. Check the last report again with Cert Doctor and tell me what changed.",
		"If nothing did, say why that may be and what to try next.",
	}},
	{protocol.Prompt{
		Name: "write_a_ticket", Title: "Write a ticket for my IT department",
		Description: "Diagnoses the address and writes a text you can send.",
		Arguments: []protocol.PromptArgument{
			must(addressBlank, addressSays),
			may("who", "Who the ticket is for, such as the network team"),
		},
	}, []string{
		"I need a ticket about a connection to {address} that does not work.",
		"It is for: {who}.",
		"Diagnose the address with Cert Doctor and write the ticket from its report: what happens, what the cause is and what I ask them to do. Keep the facts and the fingerprints as the report has them, and tell me which host names and paths are in the text before I send it.",
	}},
	{protocol.Prompt{
		Name: "check_my_servers", Title: "Check the servers my program needs",
		Description: "Diagnoses a list of addresses and says which work.",
		Arguments: []protocol.PromptArgument{
			must("addresses", "The addresses, with commas between them"),
		},
	}, []string{
		"Check with Cert Doctor whether programs on this computer can connect to each of these: {addresses}.",
		"Give me a short table: the address, whether it works, and the cause where it does not. Say when a certificate ends soon. If several fail for the same cause, say so once.",
	}},
	{protocol.Prompt{
		Name: "through_the_proxy", Title: "Which programs go through the proxy?",
		Description: "Says which way each program goes to an address, and why.",
		Arguments: []protocol.PromptArgument{
			must(addressBlank, addressSays),
		},
	}, []string{
		"Which programs on this computer go through the proxy to {address}, and which go past it?",
		"Diagnose the address with Cert Doctor, read the part programs of its report, and tell me what decides it for each and how to change it.",
	}},
}

func prompts() []protocol.Prompt {
	out := make([]protocol.Prompt, len(conversations))
	for i, c := range conversations {
		out[i] = c.Prompt
	}
	return out
}

// say is a prompt with its blanks filled in.
func say(name string, given map[string]string) (string, error) {
	c := conversations[slices.IndexFunc(conversations, func(c conversation) bool { return c.Name == name })]
	known := map[string]string{}
	for _, a := range c.Arguments {
		if n := utf8.RuneCountInString(given[a.Name]); n > longestBlank {
			return "", fmt.Errorf("%s is %d characters long and the prompt %s takes at most %d. Give a shorter one", a.Name, n, name, longestBlank)
		}
		value := protocol.Clean(strings.TrimSpace(given[a.Name]), longestBlank)
		if value == "" && a.Required {
			return "", fmt.Errorf("the prompt %s needs %s: %s", name, a.Name, a.Description)
		}
		known[a.Name] = value
	}
	for _, blank := range slices.Sorted(maps.Keys(given)) {
		if _, ok := known[blank]; !ok {
			return "", fmt.Errorf("the prompt has no blank called %q", protocol.Clean(blank, 60))
		}
	}
	var out []string
	for _, line := range c.lines {
		if filled, whole := fillIn(line, known); whole {
			out = append(out, filled)
		}
	}
	return strings.Join(out, "\n"), nil
}

// fillIn puts the values into a line, and says whether every blank of it had
// one. In one pass, so a value holding {something} stays the text it is.
func fillIn(line string, values map[string]string) (string, bool) {
	whole := true
	pairs := make([]string, 0, 2*len(values))
	for name, value := range values {
		if value == "" && strings.Contains(line, "{"+name+"}") {
			whole = false
		}
		pairs = append(pairs, "{"+name+"}", value)
	}
	return strings.NewReplacer(pairs...).Replace(line), whole
}
