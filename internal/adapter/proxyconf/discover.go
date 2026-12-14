package proxyconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// WINDOWS IS ASKED WHERE THIS NETWORK'S SCRIPT IS IN A PROCESS OF ITS OWN - D29.
//
// WHY A PROCESS. WinHttpDetectAutoProxyConfigUrl takes no handle and no
// deadline, so nothing can stop it once it runs, and with a silent DNS server it
// runs for seven seconds per search (probe S39, E2, G5). A goroutine left behind
// would keep a native call asking DNS through the measurement of the layers after
// this one - the reason ADR150 moved PAC files out of this process. A process
// ends when this layer's deadline does.
//
// THE CHILD IS THIS SAME PROGRAM, started again by the path os.Executable gives
// and one argument (cmd/certdoctor) - the shape of the PAC sandbox, for the same
// reasons. It reads nothing from its parent and writes one JSON line.

// DiscoveryChild is a started discovery process, seen from its parent.
type DiscoveryChild struct {
	// Out is what the child writes.
	Out io.Reader
	// Wait waits for the child to end and gives its exit code.
	Wait func() int
}

// StartDiscovery starts the process discovery runs in, ended when ctx is.
type StartDiscovery func(ctx context.Context) (DiscoveryChild, error)

// Discoverer asks Windows through a process of its own.
type Discoverer struct {
	// Start starts the process. A nil one is a gap in certdoctor and says so.
	Start StartDiscovery
	// Program is this program's version, and the child refuses to be believed
	// when it is another program - a file replaced while a run was going.
	Program string
}

// discoveryProtocol changes whenever the line changes shape.
const discoveryProtocol = 1

// discoveryLineLimit bounds the line the parent reads. The address in it is at
// most stringCeiling UTF-16 units on Windows, which JSON can make six bytes each
// at worst - so a MiB holds any honest line and refuses one that is not.
const discoveryLineLimit = 1 << 20

// discoveryLine is the child's one line.
type discoveryLine struct {
	Protocol    int    `json:"protocol"`
	Program     string `json:"program"`
	Outcome     string `json:"outcome"`
	URL         string `json:"url,omitempty"`
	Source      string `json:"source,omitempty"`
	Detail      string `json:"detail,omitempty"`
	DisableWpad string `json:"disable_wpad"`
}

// The words of the line. A child can only end in these three: running out of
// time and breaking are what the parent sees, never what the child says.
var (
	outcomeWords = map[proxy.DiscoveryOutcome]string{
		proxy.DiscoveryFound: "found", proxy.DiscoveryNone: "none", proxy.DiscoveryFailed: "failed",
	}
	switchWords = map[proxy.Tristate]string{proxy.On: "on", proxy.Off: "off", proxy.Unasked: "unknown"}
)

// Sentences for a process that did not give a usable answer, completed after
// "certdoctor's own process for asking Windows where its automatic
// configuration script is failed: ".
const (
	discoveryNotStarted = "it could not be started"
	discoveryUnreadable = "it answered with something this program cannot read"
	discoveryNoStart    = "this run was given no way to start it"
)

// Discover asks Windows where this network's automatic configuration script is.
//
// WHO STOPPED THE CHILD IS DECIDED BY ctx.Err() AND NOTHING ELSE - ADR81, which
// measured that the state a killed process ends in differs between platforms.
// A child ended by this layer's deadline is a timeout, whatever it wrote.
func (d Discoverer) Discover(ctx context.Context) proxy.Discovery {
	if d.Start == nil {
		return broken(discoveryNoStart)
	}
	child, err := d.Start(ctx)
	if err != nil {
		return broken(discoveryNotStarted)
	}
	line, readErr := readDiscovery(child.Out)
	code := child.Wait()
	switch {
	case ctx.Err() != nil:
		return proxy.Discovery{Outcome: proxy.DiscoveryTimedOut}
	case code != 0:
		return broken(fmt.Sprintf("it ended with exit code %d", code))
	case readErr != nil:
		return broken(discoveryUnreadable)
	}
	found, ok := d.accept(line)
	if !ok {
		return broken(discoveryUnreadable)
	}
	return found
}

// readDiscovery reads the child's line with a limit, and the whole of it.
//
// THE REST OF THE STREAM IS READ TOO, so a child writing more than its line
// cannot block on a full pipe while its parent waits for it to end.
func readDiscovery(out io.Reader) (discoveryLine, error) {
	var line discoveryLine
	raw, err := io.ReadAll(io.LimitReader(out, discoveryLineLimit+1))
	if err != nil {
		return line, err
	}
	_, _ = io.Copy(io.Discard, out)
	if len(raw) > discoveryLineLimit {
		return line, errors.New("a line longer than this program reads")
	}
	return line, json.Unmarshal(raw, &line)
}

// accept turns the child's line into an answer, refusing one that is not whole.
//
// EVERY FIELD IS CHECKED AGAINST A CLOSED LIST, because the address in it came
// off the network: a lease or a DNS answer anybody on the local network can
// shape. A word this program does not know is a line it cannot read.
func (d Discoverer) accept(line discoveryLine) (proxy.Discovery, bool) {
	if line.Protocol != discoveryProtocol || line.Program != d.Program {
		return proxy.Discovery{}, false
	}
	outcome, known := wordOf(outcomeWords, line.Outcome)
	state, stated := wordOf(switchWords, line.DisableWpad)
	if !known || !stated {
		return proxy.Discovery{}, false
	}
	found := proxy.Discovery{Outcome: outcome, DisableWpad: state}
	switch outcome {
	case proxy.DiscoveryFound:
		if line.URL == "" || (line.Source != proxy.NamedByDHCP && line.Source != proxy.NamedByDNS) {
			return proxy.Discovery{}, false
		}
		found.URL, found.Source = line.URL, line.Source
	case proxy.DiscoveryFailed:
		if line.Detail == "" {
			return proxy.Discovery{}, false
		}
		found.Detail = line.Detail
	default:
		// "none" is the only other word in outcomeWords, and the outcome is the
		// whole of that answer.
	}
	return found, true
}

// wordOf finds the value a word stands for.
func wordOf[K comparable](words map[K]string, word string) (K, bool) {
	for value, said := range words {
		if said == word {
			return value, true
		}
	}
	var none K
	return none, false
}

// broken is a discovery whose process failed, with this program's words for how.
func broken(detail string) proxy.Discovery {
	return proxy.Discovery{Outcome: proxy.DiscoveryBroken, Detail: detail}
}

// ServeDiscovery is the whole life of a discovery process: it asks, writes one
// line and says which exit code to end with.
//
// THE ASKING ARRIVES AS AN ARGUMENT so the parent's half can be tested on every
// platform against a real child, without that child asking anybody's network.
func ServeDiscovery(w io.Writer, program string, detect func() proxy.Discovery) int {
	found := detect()
	line := discoveryLine{
		Protocol: discoveryProtocol, Program: program,
		Outcome: outcomeWords[found.Outcome], URL: found.URL, Source: found.Source, Detail: found.Detail,
		DisableWpad: switchWords[found.DisableWpad],
	}
	// A structure of strings and a number has no value json refuses.
	raw, _ := json.Marshal(line)
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return 1
	}
	return 0
}

// The two ways Windows is asked, in the order D29 fixed: DHCP alone first,
// and DNS only when DHCP gave nothing. Microsoft documents that order for both
// flags in one call, and two calls are what say which of them found the script.
//
// SOURCE: Microsoft, WinHttpDetectAutoProxyConfigUrl, read 2026-12-08 -
// WINHTTP_AUTO_DETECT_TYPE_DHCP is 0x1 and WINHTTP_AUTO_DETECT_TYPE_DNS_A 0x2.
// https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpdetectautoproxyconfigurl
var searches = []struct {
	flags  uint32
	source string
	via    string
}{
	{flags: 0x1, source: proxy.NamedByDHCP, via: "DHCP"},
	{flags: 0x2, source: proxy.NamedByDNS, via: "DNS"},
}

// detectProcedure is the function asked, named in what a failure says.
const detectProcedure = "WinHttpDetectAutoProxyConfigUrl"

// errorAutodetectionFailed is ERROR_WINHTTP_AUTODETECTION_FAILED, from
// winhttp.h: the search found no script. Probe S39 measured it also for a DNS
// server that never answered (E2), which is why DiscoveryNone says what was
// found and never that nothing exists.
const errorAutodetectionFailed = 12180

// answer is what one call said.
type answer struct {
	url string
	// failed says the call returned FALSE, and code is the number it gave.
	failed bool
	code   uintptr
	// unreadable says the address had no terminator within reach.
	unreadable bool
}

// detectWith asks through DHCP and then DNS, and says what that came to.
//
// A FAILURE THAT IS NOT "FOUND NOTHING" DOES NOT STOP THE SECOND SEARCH, because
// Windows asked with both flags goes on to DNS too - but it is what the answer
// reports when neither search finds a script, since "nothing found" would then
// be a claim the first search never made.
func detectWith(ask func(flags uint32) answer, disabled proxy.Tristate) proxy.Discovery {
	problem := ""
	for _, search := range searches {
		got := ask(search.flags)
		switch {
		case got.failed && got.code == errorAutodetectionFailed:
			continue
		case got.failed:
			problem = first(problem, fmt.Sprintf("%s, asked through %s, ended with error %d",
				detectProcedure, search.via, got.code))
		case got.unreadable:
			problem = first(problem, fmt.Sprintf("%s, asked through %s, returned an address with no end within "+
				"the length this program will read", detectProcedure, search.via))
		case got.url == "":
			problem = first(problem, fmt.Sprintf("%s, asked through %s, reported success and named no address",
				detectProcedure, search.via))
		default:
			return proxy.Discovery{Outcome: proxy.DiscoveryFound, URL: got.url, Source: search.source,
				DisableWpad: disabled}
		}
	}
	if problem != "" {
		return proxy.Discovery{Outcome: proxy.DiscoveryFailed, Detail: problem, DisableWpad: disabled}
	}
	return proxy.Discovery{Outcome: proxy.DiscoveryNone, DisableWpad: disabled}
}

// first keeps the earlier of two problems.
func first(kept, next string) string {
	if kept != "" {
		return kept
	}
	return next
}

// regDWORD is REG_DWORD from winnt.h - written here because the switch is read
// on every platform's tests, not only where syscall carries the constant.
const regDWORD = 4

// switchOf reads what the registry held for DisableWpad.
//
// ONLY 1 IS ON. Microsoft documents the value as a DWORD set to 1, and probe S39
// measured 1. A value of another type, size or number is one this program cannot
// say Windows reads either way, so it is unknown - inviolable rule 15.
//
// SOURCE: Microsoft, "How to disable HTTP proxy features", read 2026-12-09.
// https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-http-proxy-auth-features
func switchOf(errno uintptr, kind, size uint32, data [4]byte) proxy.Tristate {
	switch {
	case errno == errorFileNotFound:
		// No key, or no value in it: nobody set the switch.
		return proxy.Off
	case errno != 0, kind != regDWORD, size != 4:
		return proxy.Unasked
	}
	switch value := uint32(data[0]) | uint32(data[1])<<8 | uint32(data[2])<<16 | uint32(data[3])<<24; value {
	case 0:
		return proxy.Off
	case 1:
		return proxy.On
	default:
		return proxy.Unasked
	}
}
