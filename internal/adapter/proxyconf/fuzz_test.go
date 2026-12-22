package proxyconf

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// FuzzTheChildsLineIsAcceptedOnlyWhole reads the one line the process that asks
// Windows for its proxy script writes. The address in it came off the local
// network, where anybody can answer.
//
// What it holds: an answer that says a script was found carries its address and
// one of the two ways it can be found, and no other answer carries an address -
// so nothing is fetched that Windows did not name.
func FuzzTheChildsLineIsAcceptedOnlyWhole(f *testing.F) {
	for _, seed := range []string{
		`{"protocol":1,"program":"p","outcome":"found","url":"http://wpad.corp.example/wpad.dat","source":"` + proxy.NamedByDHCP + `","disable_wpad":"off"}`,
		`{"protocol":1,"program":"p","outcome":"none","disable_wpad":"unknown"}`,
		`{"protocol":1,"program":"p","outcome":"failed","detail":"why","disable_wpad":"on"}`,
		`{"protocol":1,"program":"p","outcome":"found","disable_wpad":"off"}`, `{}`, `null`, `[`, ``,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, written string) {
		line, err := readDiscovery(strings.NewReader(written))
		if err != nil {
			return
		}
		found, ok := Discoverer{Program: "p"}.accept(line)
		if !ok {
			return
		}
		named := found.Source == proxy.NamedByDHCP || found.Source == proxy.NamedByDNS
		if (found.Outcome == proxy.DiscoveryFound) != (found.URL != "" && named) {
			t.Fatalf("%q was accepted as %+v", written, found)
		}
	})
}
