package proxy

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/status"
)

// discovering is a port that hands back one answer and counts the asking.
func discovering(asked *int, found Discovery) func(context.Context) Discovery {
	return func(context.Context) Discovery {
		if asked != nil {
			*asked++
		}
		return found
	}
}

// searchingLens is a readable place that names nothing and has discovery on -
// the ordinary Windows machine (OBS108).
func searchingLens(stack Stack) Lens {
	lens := silentLens(stack)
	lens.AutoDetect = On
	return lens
}

// discoverLayer walks the layer the way the orchestrator does since D29: read,
// ask Windows, fetch the scripts, ask the proxies.
func discoverLayer(t *testing.T, in Input) Result {
	t.Helper()
	ctx := context.Background()
	return Challenge(ctx, in, Ask(ctx, in, Discover(ctx, in, Read(ctx, in))))
}

const (
	discoveredURL = "http://wpad.corp.example/wpad.dat"
	namedURL      = "http://pac.corp.example/proxy.pac"
)

func foundBy(source string, disabled Tristate) Discovery {
	return Discovery{Outcome: DiscoveryFound, URL: discoveredURL, Source: source, DisableWpad: disabled}
}

// TestWindowsIsAskedOnlyWhereAPlaceHasDiscoveryOn: a machine whose settings turn
// discovery off has programs that do not search, and asking anyway would send a
// query on its behalf that none of them sends.
func TestWindowsIsAskedOnlyWhereAPlaceHasDiscoveryOn(t *testing.T) {
	unread := Lens{Stack: StackWinINET, Source: "test", AutoDetect: On}
	off := silentLens(StackWinINET)
	off.AutoDetect = Off
	for name, c := range map[string]struct {
		lens Lens
		want int
	}{
		"discovery on":              {searchingLens(StackWinINET), 1},
		"discovery off":             {off, 0},
		"discovery never asked":     {silentLens(StackWinINET), 0},
		"on, in a place not read":   {unread, 0},
		"on, beside a proxy it has": {func() Lens { l := namingLens(StackWinINET, "p.example:8080"); l.AutoDetect = On; return l }(), 1},
	} {
		var asked int
		discoverLayer(t, Input{Lenses: lensesOf(c.lens), Target: target,
			Discover: discovering(&asked, Discovery{Outcome: DiscoveryNone})})
		if asked != c.want {
			t.Errorf("%s: Windows asked %d time(s), want %d", name, asked, c.want)
		}
	}
}

// TestNothingFoundByDiscoveryPassesAndSaysWhatThePassRestsOn is D29 answer 4:
// the ordinary Windows machine can now pass this layer, and its row names the
// two things the pass does not cover.
//
// THE CANARY IS THE SAME MACHINE WITHOUT THE PORT, which has to stay UNKNOWN:
// a pass that did not depend on the asking would be the layer passing over a
// search nobody performed.
func TestNothingFoundByDiscoveryPassesAndSaysWhatThePassRestsOn(t *testing.T) {
	in := Input{Lenses: lensesOf(searchingLens(StackWinINET)), Target: target}
	if result := discoverLayer(t, in); result.Status != status.Unknown {
		t.Fatalf("canary: without asking Windows the layer came back %s", result.Status)
	}

	in.Discover = discovering(nil, Discovery{Outcome: DiscoveryNone, DisableWpad: Off})
	result := discoverLayer(t, in)
	if result.Status != status.Pass {
		t.Errorf("nothing found came back %s / %s: %q", result.Status, result.Reason, result.Detail)
	}
	if !strings.Contains(result.Detail, "Windows found no script by automatic proxy discovery when this run asked") {
		t.Errorf("the sentence does not say what Windows found and when: %q", result.Detail)
	}
	if got, want := findingOf(t, result, StackWinINET).Caveats, []string{noneDiscovered, browsersAskDNS, serviceRemembers}; !slices.Equal(got, want) {
		t.Errorf("the place's caveats are %q, want %q", got, want)
	}
}

// TestAPlaceThatRefusedStillHoldsThePassBack: the search answered, but a place
// that could not be read is one this run cannot speak for.
func TestAPlaceThatRefusedStillHoldsThePassBack(t *testing.T) {
	result := discoverLayer(t, Input{
		Lenses:   lensesOf(searchingLens(StackWinINET), Lens{Stack: StackWinHTTP, Source: "test"}),
		Target:   target,
		Discover: discovering(nil, Discovery{Outcome: DiscoveryNone}),
	})
	if result.Status != status.Unknown || result.Reason != status.ReasonUndetermined ||
		!strings.Contains(result.Detail, "Windows found no script by automatic proxy discovery when this run asked, "+
			"but 1 of its 2 places refused") {
		t.Errorf("came back %s / %s: %q", result.Status, result.Reason, result.Detail)
	}
}

// TestADiscoveredScriptIsFetchedAndNamedByHowWindowsFoundIt: the address joins
// the scripts this run asks about, before anything is authorised, and its row
// says where it came from and who uses it.
func TestADiscoveredScriptIsFetchedAndNamedByHowWindowsFoundIt(t *testing.T) {
	for _, c := range []struct {
		found   Discovery
		caveats []string
	}{
		{foundBy(NamedByDNS, Off), []string{browsersAskDNS, serviceRemembers}},
		{foundBy(NamedByDHCP, On), []string{serviceRemembers, wpadDisabled}},
		{foundBy(NamedByDHCP, Unasked), []string{serviceRemembers, wpadUnread}},
	} {
		in := Input{Lenses: lensesOf(searchingLens(StackWinINET)), Target: target,
			Discover: discovering(nil, c.found)}
		if reading := Discover(context.Background(), in, Read(context.Background(), in)); !slices.Equal(reading.Scripts, []string{discoveredURL}) {
			t.Errorf("%s: the scripts to authorise are %q", c.found.Source, reading.Scripts)
		}
		var asked []string
		in.Evaluate = answering(&asked, answeredWith("DIRECT"))
		result := discoverLayer(t, in)
		row := scriptRowOf(t, result)
		if !slices.Equal(asked, []string{discoveredURL}) || !slices.Equal(row.NamedBy, []string{c.found.Source}) {
			t.Errorf("%s: fetched %q, row named by %q", c.found.Source, asked, row.NamedBy)
		}
		if !slices.Equal(row.Caveats, c.caveats) {
			t.Errorf("%s: the script's caveats are %q, want %q", c.found.Source, row.Caveats, c.caveats)
		}
		if got := findingOf(t, result, StackWinINET).Caveats; !slices.Equal(got, []string{scriptDiscovered}) {
			t.Errorf("%s: the place's caveats are %q", c.found.Source, got)
		}
		if result.Status != status.Pass {
			t.Errorf("%s: a settled discovered script came back %s: %q", c.found.Source, result.Status, result.Detail)
		}
	}
}

// TestOneScriptNamedByTheSettingsAndByDiscoveryIsOneRow: discovery goes first,
// because that is the order WinHTTP takes them in (probe S39, F6-F8).
func TestOneScriptNamedByTheSettingsAndByDiscoveryIsOneRow(t *testing.T) {
	lens := searchingLens(StackWinINET)
	lens.PACURL = discoveredURL
	result := discoverLayer(t, Input{Lenses: lensesOf(lens), Target: target,
		Discover: discovering(nil, foundBy(NamedByDHCP, Off)), Evaluate: answering(nil, answeredWith("DIRECT"))})
	if got, want := scriptRowOf(t, result).NamedBy, []string{NamedByDHCP, StackWinINET.String()}; !slices.Equal(got, want) {
		t.Errorf("named by %q, want %q", got, want)
	}
}

// TestAFoundScriptWithNoAddressOrSourceIsOurGap: an adapter that said found and
// named nothing is ours to fix, and must not become a row with no address.
func TestAFoundScriptWithNoAddressOrSourceIsOurGap(t *testing.T) {
	for name, found := range map[string]Discovery{
		"no address":     {Outcome: DiscoveryFound, Source: NamedByDNS},
		"unknown source": {Outcome: DiscoveryFound, URL: discoveredURL, Source: NamedByScript},
	} {
		var asked []string
		result := discoverLayer(t, Input{Lenses: lensesOf(searchingLens(StackWinINET)), Target: target,
			Discover: discovering(nil, found), Evaluate: answering(&asked, answeredWith("DIRECT"))})
		if result.Reason != status.ReasonProbeError || !strings.Contains(result.Detail, unnamedScript) || len(asked) != 0 {
			t.Errorf("%s: %s / %s, fetched %q: %q", name, result.Status, result.Reason, asked, result.Detail)
		}
	}
}

// TestEveryWayAskingWindowsCanFailGetsItsOwnWord is D29 answer 4: a number from
// Windows is undetermined, our deadline a timeout, our process probe_error -
// and the place's row says the same thing the layer does.
func TestEveryWayAskingWindowsCanFailGetsItsOwnWord(t *testing.T) {
	for _, c := range []struct {
		found  Discovery
		reason status.Reason
		phrase string
	}{
		{Discovery{Outcome: DiscoveryFailed, Detail: "it ended with error 5"}, status.ReasonUndetermined,
			"asking Windows where its automatic configuration script is failed: it ended with error 5"},
		{Discovery{Outcome: DiscoveryFailed}, status.ReasonUndetermined, "failed: " + noDetail},
		{Discovery{Outcome: DiscoveryTimedOut}, status.ReasonTimeout, "a longer limit for one layer gives it room"},
		{Discovery{Outcome: DiscoveryBroken, Detail: "it ended with exit code 2"}, status.ReasonProbeError,
			"certdoctor's own process for asking Windows where its automatic configuration script is failed: " +
				"it ended with exit code 2"},
		{Discovery{Outcome: DiscoveryOutcome(99)}, status.ReasonProbeError, "certdoctor's own process"},
	} {
		result := discoverLayer(t, Input{Lenses: lensesOf(searchingLens(StackWinINET)), Target: target,
			Discover: discovering(nil, c.found)})
		if result.Status != status.Unknown || result.Reason != c.reason || !strings.Contains(result.Detail, c.phrase) {
			t.Errorf("%+v came back %s / %s: %q", c.found, result.Status, result.Reason, result.Detail)
		}
		caveats := findingOf(t, result, StackWinINET).Caveats
		if len(caveats) != 1 || !strings.Contains(caveats[0], c.phrase) ||
			!strings.HasSuffix(caveats[0], "so a proxy found that way would not appear here") {
			t.Errorf("%+v: the place's caveats are %q", c.found, caveats)
		}
	}
}

// TestAnOpenScriptBesideFailedDiscoveryNamesBoth: the script decides the word,
// and the sentence names both things this run left open.
func TestAnOpenScriptBesideFailedDiscoveryNamesBoth(t *testing.T) {
	lens := searchingLens(StackWinINET)
	lens.PACURL = namedURL
	result := discoverLayer(t, Input{Lenses: lensesOf(lens), Target: target,
		Discover: discovering(nil, Discovery{Outcome: DiscoveryTimedOut}),
		Evaluate: answering(nil, ScriptAnswer{Detail: "the dial failed"})})
	if result.Reason != status.ReasonUndetermined ||
		!strings.Contains(result.Detail, "both points at an automatic configuration script this run did not settle "+
			"and has automatic proxy discovery on, and this layer's time ran out") {
		t.Errorf("came back %s / %s: %q", result.Status, result.Reason, result.Detail)
	}
}

// TestANamedProxyBesideUnfinishedDiscoveryWarns: the proxy is a fact, and
// whether it is the whole answer is not.
func TestANamedProxyBesideUnfinishedDiscoveryWarns(t *testing.T) {
	lens := namingLens(StackWinINET, "proxy.example:8080")
	lens.AutoDetect = On
	result := discoverLayer(t, Input{Lenses: lensesOf(lens), Target: target,
		Discover: discovering(nil, Discovery{Outcome: DiscoveryFailed, Detail: "it ended with error 5"})})
	if result.Status != status.Warn || !strings.Contains(result.Detail, "failed: it ended with error 5 - so what is "+
		"listed below may not be the whole answer") {
		t.Errorf("came back %s: %q", result.Status, result.Detail)
	}
}

// TestTheDiscoveredScriptWinsAndTheSentenceSaysSo is the owner's answer of
// 2026-12-09: two scripts sending the target differently stay a WARN, and when
// one was discovered and the other named in the settings, the sentence names
// the one Windows and the browsers use.
func TestTheDiscoveredScriptWinsAndTheSentenceSaysSo(t *testing.T) {
	ask := func(found Discovery, onCommandLine bool, discovered, named string) Result {
		lens := searchingLens(StackWinINET)
		in := Input{Lenses: lensesOf(lens), Target: target, Discover: discovering(nil, found),
			Evaluate: answeringEach(map[string]ScriptAnswer{discoveredURL: answeredWith(discovered), namedURL: answeredWith(named)})}
		if onCommandLine {
			in.ScriptURL = namedURL
		} else {
			lens.PACURL = namedURL
			in.Lenses = lensesOf(lens)
		}
		return discoverLayer(t, in)
	}
	const winner, plain = "use the discovered one", "more than one automatic configuration script"

	if result := ask(foundBy(NamedByDHCP, Off), false, "DIRECT", "PROXY proxy.example:8080"); result.Status != status.Warn ||
		!strings.Contains(result.Detail, winner) {
		t.Errorf("discovered against named came back %s: %q", result.Status, result.Detail)
	}
	if result := ask(foundBy(NamedByDHCP, Unasked), false, "DIRECT", "PROXY proxy.example:8080"); !strings.Contains(result.Detail, winner) {
		t.Errorf("a switch nobody could read still has a winner: %q", result.Detail)
	}
	if result := ask(foundBy(NamedByDHCP, Off), false, "DIRECT", "DIRECT"); result.Status != status.Pass {
		t.Errorf("two scripts agreeing came back %s: %q", result.Status, result.Detail)
	}
	if result := ask(foundBy(NamedByDHCP, On), false, "DIRECT", "PROXY proxy.example:8080"); !strings.Contains(result.Detail, plain) {
		t.Errorf("with DisableWpad set nobody on WinHTTP takes the discovered script, yet: %q", result.Detail)
	}
	// Canary: a script the user named is no setting of this machine, so no rule
	// of the machine's says which of the two wins.
	if result := ask(foundBy(NamedByDHCP, Off), true, "DIRECT", "PROXY proxy.example:8080"); result.Status != status.Warn ||
		!strings.Contains(result.Detail, plain) {
		t.Errorf("canary: discovered against the command line came back %s: %q", result.Status, result.Detail)
	}
}

// TestEveryRowWithDiscoverySurvivesTheContract: the new rows go through the
// same contract every other row does.
func TestEveryRowWithDiscoverySurvivesTheContract(t *testing.T) {
	for _, found := range []Discovery{
		{Outcome: DiscoveryNone}, foundBy(NamedByDNS, On), {Outcome: DiscoveryFailed}, {Outcome: DiscoveryTimedOut},
		{Outcome: DiscoveryBroken},
	} {
		result := discoverLayer(t, Input{Lenses: lensesOf(searchingLens(StackWinINET)), Target: target,
			Discover: discovering(nil, found), Evaluate: answering(nil, answeredWith("PROXY proxy.example:8080"))})
		for _, finding := range result.Findings {
			if broken := finding.Breach(); broken != "" {
				t.Errorf("%+v: a row this layer produced %s", found, broken)
			}
		}
	}
}
