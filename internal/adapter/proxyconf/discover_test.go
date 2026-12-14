package proxyconf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// asking is a fake Windows: one answer per flag, and a record of what was asked.
func asking(asked *[]uint32, answers map[uint32]answer) func(uint32) answer {
	return func(flags uint32) answer {
		*asked = append(*asked, flags)
		return answers[flags]
	}
}

var (
	nothing = answer{failed: true, code: errorAutodetectionFailed}
	denied  = answer{failed: true, code: 5}
)

// TestDHCPIsAskedFirstAndDNSOnlyWhenItFoundNothing is the order D29 fixed, and
// which search found the script is what the row's named_by says.
func TestDHCPIsAskedFirstAndDNSOnlyWhenItFoundNothing(t *testing.T) {
	for _, c := range []struct {
		name    string
		answers map[uint32]answer
		asked   int
		want    proxy.Discovery
	}{
		{"dhcp finds it", map[uint32]answer{0x1: {url: "http://wpad/wpad.dat"}}, 1,
			proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: "http://wpad/wpad.dat", Source: proxy.NamedByDHCP}},
		{"dns finds it", map[uint32]answer{0x1: nothing, 0x2: {url: "http://wpad.corp/wpad.dat"}}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: "http://wpad.corp/wpad.dat", Source: proxy.NamedByDNS}},
		{"neither finds one", map[uint32]answer{0x1: nothing, 0x2: nothing}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryNone}},
		{"dhcp fails, dns finds it", map[uint32]answer{0x1: denied, 0x2: {url: "http://wpad.corp/wpad.dat"}}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: "http://wpad.corp/wpad.dat", Source: proxy.NamedByDNS}},
		{"dhcp fails, dns finds nothing", map[uint32]answer{0x1: denied, 0x2: nothing}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFailed,
				Detail: "WinHttpDetectAutoProxyConfigUrl, asked through DHCP, ended with error 5"}},
		{"both fail, the first is said", map[uint32]answer{0x1: denied, 0x2: {failed: true, code: 6}}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFailed,
				Detail: "WinHttpDetectAutoProxyConfigUrl, asked through DHCP, ended with error 5"}},
		{"an address with no end", map[uint32]answer{0x1: nothing, 0x2: {unreadable: true}}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFailed, Detail: "WinHttpDetectAutoProxyConfigUrl, asked " +
				"through DNS, returned an address with no end within the length this program will read"}},
		{"success naming nothing", map[uint32]answer{0x1: {}, 0x2: nothing}, 2,
			proxy.Discovery{Outcome: proxy.DiscoveryFailed,
				Detail: "WinHttpDetectAutoProxyConfigUrl, asked through DHCP, reported success and named no address"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked []uint32
			got := detectWith(asking(&asked, c.answers), proxy.On)
			c.want.DisableWpad = proxy.On
			if got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
			if len(asked) != c.asked || asked[0] != 0x1 {
				t.Errorf("asked %#x, want %d search(es) starting with DHCP", asked, c.asked)
			}
		})
	}
}

// TestOnlyADWORDOfOneTurnsWPADOff: the switch is read the way Microsoft
// documents it, and anything else is unknown rather than guessed.
func TestOnlyADWORDOfOneTurnsWPADOff(t *testing.T) {
	for _, c := range []struct {
		name  string
		errno uintptr
		kind  uint32
		size  uint32
		data  [4]byte
		want  proxy.Tristate
	}{
		{"no key or no value", errorFileNotFound, 0, 0, [4]byte{}, proxy.Off},
		{"access denied", 5, 0, 0, [4]byte{}, proxy.Unasked},
		{"a DWORD of one", 0, regDWORD, 4, [4]byte{1}, proxy.On},
		{"a DWORD of zero", 0, regDWORD, 4, [4]byte{}, proxy.Off},
		{"a DWORD of two", 0, regDWORD, 4, [4]byte{2}, proxy.Unasked},
		{"one in a high byte", 0, regDWORD, 4, [4]byte{0, 0, 0, 1}, proxy.Unasked},
		{"a string", 0, 1, 4, [4]byte{'1'}, proxy.Unasked},
		{"a short value", 0, regDWORD, 2, [4]byte{1}, proxy.Unasked},
	} {
		if got := switchOf(c.errno, c.kind, c.size, c.data); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// child is a process that wrote out and ended with code.
func child(out string, code int) StartDiscovery {
	return func(context.Context) (DiscoveryChild, error) {
		return DiscoveryChild{Out: strings.NewReader(out), Wait: func() int { return code }}, nil
	}
}

// lineOf is what ServeDiscovery writes for one answer.
func lineOf(t *testing.T, program string, found proxy.Discovery) string {
	t.Helper()
	var out bytes.Buffer
	if code := ServeDiscovery(&out, program, func() proxy.Discovery { return found }); code != 0 {
		t.Fatalf("serving %+v ended with %d", found, code)
	}
	return out.String()
}

// TestEveryAnswerAChildCanGiveArrivesWhole: the three ways a child can end, out
// through the line and back.
func TestEveryAnswerAChildCanGiveArrivesWhole(t *testing.T) {
	for _, found := range []proxy.Discovery{
		{Outcome: proxy.DiscoveryFound, URL: "http://wpad.corp/wpad.dat", Source: proxy.NamedByDNS, DisableWpad: proxy.Unasked},
		{Outcome: proxy.DiscoveryNone, DisableWpad: proxy.Off},
		{Outcome: proxy.DiscoveryFailed, Detail: "it ended with error 5", DisableWpad: proxy.On},
	} {
		got := Discoverer{Start: child(lineOf(t, "1.0", found), 0), Program: "1.0"}.Discover(context.Background())
		if got != found {
			t.Errorf("sent %+v, read %+v", found, got)
		}
	}
}

// TestALineThatIsNotWholeIsOurProcessBreaking: the address came off the network,
// so every field is held to a closed list, and a line that fails one says
// nothing about this machine.
func TestALineThatIsNotWholeIsOurProcessBreaking(t *testing.T) {
	good := `{"protocol":1,"program":"1.0","outcome":"none","disable_wpad":"off"}`
	if got := (Discoverer{Start: child(good, 0), Program: "1.0"}).Discover(context.Background()); got.Outcome != proxy.DiscoveryNone {
		t.Fatalf("canary: the good line came back %+v", got)
	}
	for name, line := range map[string]string{
		"not json":            `wpad`,
		"another protocol":    strings.Replace(good, `"protocol":1`, `"protocol":2`, 1),
		"another program":     strings.Replace(good, `"1.0"`, `"2.0"`, 1),
		"an unknown outcome":  strings.Replace(good, `"none"`, `"timed_out"`, 1),
		"an unknown switch":   strings.Replace(good, `"off"`, `"maybe"`, 1),
		"no switch":           `{"protocol":1,"program":"1.0","outcome":"none"}`,
		"found without url":   `{"protocol":1,"program":"1.0","outcome":"found","source":"wpad_dns","disable_wpad":"off"}`,
		"found by nobody":     `{"protocol":1,"program":"1.0","outcome":"found","url":"http://x/","source":"pac","disable_wpad":"off"}`,
		"failed without why":  `{"protocol":1,"program":"1.0","outcome":"failed","disable_wpad":"off"}`,
		"longer than a limit": `{"detail":"` + strings.Repeat("x", discoveryLineLimit) + `"}`,
	} {
		got := Discoverer{Start: child(line, 0), Program: "1.0"}.Discover(context.Background())
		if got.Outcome != proxy.DiscoveryBroken || got.Detail != discoveryUnreadable {
			t.Errorf("%s came back %+v", name, got)
		}
	}
}

// failingReader breaks after nothing.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("the pipe broke") }

// TestAProcessThatDidNotAnswerSaysHowAndNeverWhatTheMachineHas covers every way
// the process itself goes wrong, and the deadline outranking each of them.
func TestAProcessThatDidNotAnswerSaysHowAndNeverWhatTheMachineHas(t *testing.T) {
	good := `{"protocol":1,"program":"1.0","outcome":"none","disable_wpad":"off"}`
	for _, c := range []struct {
		name   string
		start  StartDiscovery
		detail string
	}{
		{"no way to start it", nil, discoveryNoStart},
		{"it would not start", func(context.Context) (DiscoveryChild, error) {
			return DiscoveryChild{}, errors.New("no such file")
		}, discoveryNotStarted},
		{"it ended badly after a good line", child(good, 3), "it ended with exit code 3"},
		{"its pipe broke", func(context.Context) (DiscoveryChild, error) {
			return DiscoveryChild{Out: failingReader{}, Wait: func() int { return 0 }}, nil
		}, discoveryUnreadable},
	} {
		got := Discoverer{Start: c.start, Program: "1.0"}.Discover(context.Background())
		if got.Outcome != proxy.DiscoveryBroken || got.Detail != c.detail {
			t.Errorf("%s came back %+v, want broken with %q", c.name, got, c.detail)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := (Discoverer{Start: child(good, 1), Program: "1.0"}).Discover(ctx); got.Outcome != proxy.DiscoveryTimedOut {
		t.Errorf("a process ended by the deadline came back %+v, want a timeout", got)
	}
}

// brokenWriter refuses every write.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestAChildThatCannotWriteItsLineEndsWithOne: the parent then reads an exit
// code and no line, which it says is its process breaking.
func TestAChildThatCannotWriteItsLineEndsWithOne(t *testing.T) {
	if code := ServeDiscovery(brokenWriter{}, "1.0", func() proxy.Discovery { return proxy.Discovery{} }); code != 1 {
		t.Errorf("a child with nowhere to write ended with %d, want 1", code)
	}
}

// TestAPlatformWithoutDiscoverySaysSoIfAskedAnyway: Detect elsewhere is never
// wired, and if it were, it would say why it answered nothing.
func TestAPlatformWithoutDiscoverySaysSoIfAskedAnyway(t *testing.T) {
	if Discovers {
		t.Skip("this platform asks Windows")
	}
	if got := Detect(); got.Outcome != proxy.DiscoveryFailed || got.Detail == "" {
		t.Errorf("Detect here came back %+v", got)
	}
}
