package proxy

import (
	"errors"
	"testing"
)

// TestTheListsThatHaveAReadingOfTheirOwn: each program's own way with a list,
// where it is not one of the readings the noproxy tool has. The rows are what
// the source cited beside each reading does, the surprising ones among them.
//
// THE CANARY IS IN THE TABLE: the same list and the same host come out both
// ways in two readings, so a table that compared nothing could not pass.
func TestTheListsThatHaveAReadingOfTheirOwn(t *testing.T) {
	for _, c := range []struct {
		name string
		read exceptions
		list string
		host string
		want bool
		err  error
	}{
		{"npm, the whole host", lastLabels, "api.example.com", "api.example.com", true, nil},
		{"npm, a suffix with a dot", lastLabels, ".example.com", "api.example.com", true, nil},
		{"npm, a suffix without one", lastLabels, "example.com", "api.example.com", true, nil},
		{"npm, half a label", lastLabels, "ample.com", "api.example.com", false, nil},
		{"npm, a longer name", lastLabels, "www.api.example.com", "api.example.com", false, nil},
		{"npm, a wildcard is a label nobody has", lastLabels, "*.example.com", "api.example.com", false, nil},
		{"npm, a star alone", lastLabels, "*", "api.example.com", false, nil},
		{"npm, spaces and an empty entry", lastLabels, " , example.com ", "api.example.com", true, nil},
		{"npm, capitals in the list", lastLabels, "Example.com", "api.example.com", false, nil},
		{"pnpm, capitals in the list", pnpmLabels, "Example.com", "api.example.com", false, errReleasesDiffer},
		{"pnpm, none", pnpmLabels, "example.com", "api.example.com", true, nil},

		{"yarn 1, a star", yarnClassicZones, "*", "api.example.com", true, nil},
		{"yarn 1, a star among others", yarnClassicZones, "*,other.test", "api.example.com", false, nil},
		{"yarn 1, a suffix", yarnClassicZones, "example.com", "api.example.com", true, nil},
		{"yarn 1, half a label", yarnClassicZones, "ample.com", "api.example.com", false, nil},
		{"yarn 1, the port of the address", yarnClassicZones, "example.com:443", "api.example.com", true, nil},
		{"yarn 1, another port", yarnClassicZones, "example.com:8443", "api.example.com", false, nil},
		{"yarn 1, a name the host holds twice", yarnClassicZones, "a", "a.b.a", false, nil},

		{"Python, a wildcard", urllibOverride, "*.example.com", "api.example.com", true, nil},
		{"Python, the beginning of a name", urllibOverride, "api.", "api.example.com", false, nil},
		{"Python, a name with no dot", urllibOverride, "<local>", "intranet", true, nil},
		{"Python, a name with one", urllibOverride, "<local>", "api.example.com", false, nil},
		{"Python, letters in brackets", urllibOverride, "[ab]pi.example.com", "api.example.com", false, errPattern},

		{"requests, the beginning of a name", requestsOverride, "api.", "api.example.com", true, nil},
		{"requests, a wildcard", requestsOverride, "*.example.com", "api.example.com", true, nil},
		{"requests, a name with no dot", requestsOverride, "<local>", "intranet", true, nil},
		{"requests, nothing between two separators", requestsOverride, ";;", "api.example.com", false, nil},
		{"requests, a sign of a regular expression", requestsOverride, "api+", "api.example.com", false, errPattern},

		{"Java, the beginning of a name", javaOverride, "api.", "api.example.com", true, nil},
		{"Java, a wildcard is a letter like any other", javaOverride, "*.example.com", "api.example.com", false, nil},
		{"Java, a name with no dot", javaOverride, "<local>", "intranet", true, nil},
		{"Java, a name with one", javaOverride, "<local>", "api.example.com", false, nil},

		{".NET Framework, a wildcard", frameworkOverride, "*.example.com", "api.example.com", true, nil},
		{".NET Framework, this computer", frameworkOverride, "", "localhost", true, nil},
		{".NET Framework, this computer by address", frameworkOverride, "", "127.0.0.1", true, nil},
		{".NET Framework, a server", frameworkOverride, "", "api.example.com", false, nil},

		{".NET, a wildcard", dotNetOverride, "*.example.com", "api.example.com", true, nil},
		{".NET, a scheme in front", dotNetOverride, "https://api.example.com", "api.example.com", true, nil},
		{".NET, a port never matches", dotNetOverride, "api.example.com:443", "api.example.com", false, nil},
		{".NET, what follows a space is dropped", dotNetOverride, "api.example.com other", "api.example.com", true, nil},
		{".NET, a name with no dot", dotNetOverride, "<local>", "intranet", true, nil},
		{".NET, a name with one", dotNetOverride, "<local>", "api.example.com", false, nil},
		{".NET, this computer by address", dotNetOverride, "<local>", "127.0.0.1", true, nil},
		{".NET, an address that may be this computer's", dotNetOverride, "<local>", "192.0.2.10", false, errPattern},
		{".NET, an address in brackets", dotNetOverride, "[2001:db8::1]", "2001:db8::1", true, nil},

		{"releases that agree", byRules(RuleNoProxyRequests, RuleNoProxyRequestsDotBoundary), ".example.com", "api.example.com", true, nil},
		{"a reading nobody wrote", byRules("no_such_reading"), "example.com", "api.example.com", false, ErrUnknownRule},
		{"releases that differ", byRules(RuleNoProxyRequests, RuleNoProxyRequestsDotBoundary), "ample.com", "api.example.com", false, errReleasesDiffer},
	} {
		got, err := c.read(c.list, Target{Scheme: "https", Host: c.host, Port: "443"})
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q for %s came out %v (%v), want %v (%v)", c.name, c.list, c.host, got, err, c.want, c.err)
		}
	}
}

// TestEveryHabitIsWholeAndOnlyNodeAndJavaWaitForASwitch holds the table to what
// the code that reads it takes for granted.
func TestEveryHabitIsWholeAndOnlyNodeAndJavaWaitForASwitch(t *testing.T) {
	if _, known := habits[HabitUnknown]; known {
		t.Error("the habit of a program nobody gave one is in the table, so its row would claim an answer")
	}
	for habit, rules := range habits {
		if rules.system != systemIgnored && rules.systemExcuses == nil {
			t.Errorf("habit %d reads the account's proxy and not its exceptions", habit)
		}
		if (len(rules.https) == 0) != (len(rules.http) == 0) {
			t.Errorf("habit %d reads variables for one scheme alone", habit)
		}
		if len(rules.https) > 0 && rules.excuses == nil {
			t.Errorf("habit %d reads a proxy from the variables and not NO_PROXY", habit)
		}
		if rules.needsSwitch != (habit == HabitNode || habit == HabitJava) {
			t.Errorf("habit %d: waits for a switch = %v", habit, rules.needsSwitch)
		}
	}
}

// TestTheOrdinaryPortStandsInForOneTheAddressDoesNotName: yarn 1 compares the
// port of an entry, and an address seldom spells its own.
func TestTheOrdinaryPortStandsInForOneTheAddressDoesNotName(t *testing.T) {
	for list, want := range map[string]bool{"example.com:443": true, "example.com:80": false} {
		if got, _ := yarnClassicZones(list, Target{Scheme: "https", Host: "api.example.com"}); got != want {
			t.Errorf("%q came out %v, want %v", list, got, want)
		}
	}
}

// TestAVariableIsNamedAsItIsSet: the name in a row is the one a person finds in
// their settings, and one this run has no list of names for keeps the name it
// was asked by.
func TestAVariableIsNamedAsItIsSet(t *testing.T) {
	set := Installed{Names: []string{"Path", "Https_Proxy"}}
	for asked, want := range map[string]string{"https_proxy": "Https_Proxy", "Path": "Path", "no_proxy": "no_proxy"} {
		if got := set.spelled(asked); got != want {
			t.Errorf("%s is named %s, want %s", asked, got, want)
		}
	}
}
