package assistants

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/core/idna"
)

// THE LIST OF HOSTS (ADR195 decision 2). It is compared with the host a run is
// about to look up, in the spelling that goes on the wire, so a name with
// letters beyond ASCII and its xn-- form are one entry. It is a list of NAMES
// and not of machines: a name on it may lead to an address anywhere, and an
// address is on it only when it is written there itself.

// MaxHosts is how many hosts a list holds. A judgement: past it a person means a
// domain, and the refusal says how to write one.
const MaxHosts = 200

// anyBelow is how a pattern for every name below a domain begins.
const anyBelow = "*."

// longestHost is the longest name DNS carries, without the dot of the root.
// Source: RFC 1035 section 2.3.4, 255 octets on the wire.
const longestHost = 253

// ReadPattern is a host a person typed as the list keeps it, or why it is not
// one: a name, an address, or a name with *. in front for every name below it.
// The name itself is not below it, so somebody who means both lists both.
func ReadPattern(typed string) (string, error) {
	host := strings.TrimSpace(typed)
	below := strings.HasPrefix(host, anyBelow)
	host = strings.TrimPrefix(host, anyBelow)
	switch {
	case host == "" || host == "*":
		return "", errors.New("it names no host. To let assistants diagnose any address, leave the list out")
	case strings.Contains(host, "://"), strings.ContainsAny(host, "/?#@"):
		return "", errors.New("it is a whole address, and the list takes the host alone, such as example.com")
	}
	if address, ok := asAddress(host); ok {
		if below {
			return "", errors.New("nothing is below an address. List the address itself")
		}
		return address, nil
	}
	if strings.Contains(host, "%") {
		return "", errors.New("it carries a zone, which names a network card of one computer. Leave out the part from the percent sign")
	}
	if strings.Contains(host, ":") {
		return "", errors.New("it carries a port, and the list is about the host whatever the port. Leave the port out")
	}
	name, err := asName(host)
	if err != nil {
		return "", err
	}
	if below {
		return anyBelow + name, nil
	}
	return name, nil
}

// ReadPatterns reads a list of them with commas in between, and an error names
// the one it cannot read.
func ReadPatterns(typed string) ([]string, error) {
	var hosts []string
	for one := range strings.SplitSeq(typed, ",") {
		host, err := ReadPattern(one)
		if err != nil {
			return nil, fmt.Errorf("%q, because %w", one, err)
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}

// asAddress is an address in the one spelling it is compared in.
func asAddress(host string) (string, bool) {
	address, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if err != nil || address.Zone() != "" {
		return "", false
	}
	return address.Unmap().String(), true
}

// asName is a name in the one spelling it is compared in: lower case, ASCII,
// without the dot of the root.
func asName(host string) (string, error) {
	name, err := idna.ToASCII(strings.ToLower(strings.TrimSuffix(host, ".")))
	if err != nil {
		return "", fmt.Errorf("it is not a name this program can ask about: %w", err)
	}
	if len(name) > longestHost {
		return "", errors.New("it is longer than any name can be")
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !isLabel(label) {
			return "", errors.New("a name is letters, digits and hyphens with dots between them, and * stands only at the start, as in *.example.com")
		}
	}
	// A name that ends in a number is read as an address by some programs and as
	// a name by others, so on a list it would say two things.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", errors.New("it ends in a number, so it is neither a name nor a whole address")
	}
	return name, nil
}

// isLabel is one part of a name, between its dots. The underscore is not a
// letter of a host name by the rules, and company networks use it, so it is
// taken.
func isLabel(label string) bool {
	return label != "" && len(label) <= 63 && !strings.ContainsFunc(label, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}

// Allows reports whether a diagnosis may be about host, as the address a run is
// given spells it. A host this program cannot read is not on any list.
func (p Permission) Allows(host string) bool {
	if len(p.Hosts) == 0 {
		return true
	}
	if address, ok := asAddress(host); ok {
		return slices.Contains(p.Hosts, address)
	}
	name, err := asName(host)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(p.Hosts, func(pattern string) bool {
		if domain, below := strings.CutPrefix(pattern, "*"); below {
			return len(name) > len(domain) && strings.HasSuffix(name, domain)
		}
		return pattern == name
	})
}

// With is the list with more hosts on it, each once and in the order given.
func With(hosts, more []string) []string {
	out := slices.Clone(hosts)
	for _, h := range more {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}
