package main

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/dns"
)

// TestThisAccountsHomeIsHandedToTheMasking is ADR182 at the point of handover:
// the masking reads no environment of its own, so a home on another disk or a
// profile share is masked only because this function was told where it is.
func TestThisAccountsHomeIsHandedToTheMasking(t *testing.T) {
	parsed, _, fault := readTarget(&options{target: "https://example.com"})
	if fault != nil {
		t.Fatalf("an ordinary URL was refused: %v", fault.message)
	}
	const home, said = "/data/people/bob", "bob read /data/people/bob/ca.pem"
	for _, c := range []struct {
		name   string
		redact bool
		home   string
		want   string
	}{
		{"under --redact", true, home, "bob read /data/people/[name-1]/ca.pem"},
		// The canaries: the flag is what promises it, and an account whose home
		// could not be read is not guessed.
		{"without --redact", false, home, said},
		{"with no home known", true, "", said},
	} {
		if got := redactionFor(&options{redact: c.redact}, parsed, dns.Nameservers{}, c.home).Text(said); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
