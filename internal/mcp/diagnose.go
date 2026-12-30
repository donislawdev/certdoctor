package mcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/switches"
	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

const (
	// mostAddresses is how many addresses one call diagnoses, one after another.
	mostAddresses = 20
	// longestAddress is the longest address taken. One copied from a browser may
	// be long, and past this it is no address anybody typed.
	longestAddress = 8 << 10
)

// options are what every diagnosis can be asked for.
type options struct {
	Timeout   int               `json:"timeout_seconds" most:"600" says:"The limit for one diagnosis in seconds. Left out or 0, it is 60. One takes 5 to 20 seconds on most computers."`
	Script    string            `json:"pac_url" says:"The address of a proxy auto-configuration script to try as well, starting with http:// or https://. Not taken while the person lets you diagnose only the hosts on a list, because a script decides by itself where a run connects."`
	Variables map[string]string `json:"with_variables" says:"Environment variables for this run only, to check what a change would do before the person makes it, such as {\"NODE_USE_SYSTEM_CA\": \"1\"}. An empty value takes the variable away. Nothing on the computer changes. The topic variables of explain lists the names."`
}

type diagnoseInput struct {
	Address string `json:"address" need:"" says:"The whole address a program cannot reach, with http:// or https:// at the start, such as https://example.com:8443."`
	options
}

type manyInput struct {
	Addresses []string `json:"addresses" need:"" says:"The whole addresses, each with http:// or https:// at the start. At most 20."`
	options
}

type againInput struct {
	Report    string            `json:"report" need:"" says:"The id of the report to make again, such as r1."`
	Variables map[string]string `json:"with_variables" says:"Environment variables for this run only, in place of the ones the first run had, to check what a change would do before the person makes it. An empty value takes the variable away. Left out, the run is the same as the first."`
}

// longestHost is the longest host a sentence repeats, which is the longest name
// DNS carries (RFC 1035 section 2.3.4).
const longestHost = 253

// asked is a diagnosis as it was asked for, kept so it can be asked for again.
// The address is the one that was typed and may hold a secret in its path, so
// what is shown is always the report's own.
type asked struct {
	address, host string
	seconds       int
	script        string
	variables     map[string]string
	// proxies are the hosts of the proxies among the variables.
	proxies []string
}

// asks reads one address and the options, or says what is wrong with them.
// Everything is held against what the person allows before anything connects.
func (c *call) asks(address string, o options) (asked, error) {
	a := asked{address: address, seconds: o.Timeout, script: o.Script, variables: o.Variables, proxies: c.proxiesIn(o.Variables)}
	if a.seconds == 0 {
		a.seconds = switches.DefaultBudgetSeconds
	}
	var err error
	if a.host, err = c.hostOf(address, "the address"); err != nil {
		return asked{}, err
	}
	if o.Script != "" {
		if _, err := c.hostOf(o.Script, "pac_url"); err != nil {
			return asked{}, err
		}
	}
	if err := checkVariables(o.Variables); err != nil {
		return asked{}, err
	}
	return a, a.beyond(c.allowed)
}

// hostOf is the host of an address the assistant gave.
func (c *call) hostOf(address, what string) (string, error) {
	if len(address) > longestAddress {
		return "", fmt.Errorf("%s is longer than %d characters", what, longestAddress)
	}
	return c.Host(address)
}

// beyond is why p does not let this run connect where it would, or nothing. It
// is the one place that knows everywhere a run goes because an assistant asked,
// so it is asked before the run and every second of it.
//
// What the computer itself is set up with - its own proxy, its own script - is
// the person's and is not asked about.
func (a asked) beyond(p assistants.Permission) error {
	if len(p.Hosts) == 0 {
		return nil
	}
	for _, host := range append([]string{a.host}, a.proxies...) {
		if !p.Allows(host) {
			return notOnTheList(host)
		}
	}
	if a.script != "" {
		// The script's own host being on the list is not enough: it may send the
		// run to any proxy and look any name up.
		return errors.New("pac_url is not taken while the person using this computer lets assistants diagnose only the hosts on a list, " +
			"because a script decides by itself where a run connects. Leave it out: a script this computer is set up with is read all the same")
	}
	return nil
}

// notOnTheList is the refusal of a host the person's list leaves out. The
// command that adds it is told only for a host the list itself would take, since
// a person may paste it into a shell - and never one for a whole domain, which
// would let in more than was asked for.
func notOnTheList(host string) error {
	why := fmt.Sprintf("the person using this computer lets assistants diagnose only the hosts on a list, and %s is not on it. get_status shows the list",
		protocol.Clean(cmp.Or(host, "a proxy without a host"), longestHost))
	pattern, err := assistants.ReadPattern(host)
	if err != nil || strings.Contains(pattern, "*") {
		return errors.New(why)
	}
	return fmt.Errorf("%s. Tell them that \"certdoctor mcp allow diagnose --only %s\" in a terminal adds it", why, pattern)
}

// args are the switches of the run. The address is behind two dashes, so it is
// an address whatever it looks like.
func (a asked) args(masked bool, more ...string) []string {
	args := []string{"--json", "--timeout=" + strconv.Itoa(a.seconds)}
	if a.script != "" {
		args = append(args, "--pac-url="+a.script)
	}
	if masked {
		args = append(args, "--redact")
	}
	return append(append(args, more...), "--", a.address)
}

// run is one diagnosis, from the question to the report on the shelf.
func (c *call) run(ctx context.Context, a asked, more ...string) (kept, error) {
	ctx, stop := context.WithTimeoutCause(ctx, time.Duration(a.seconds)*time.Second+child.Grace, errOverran)
	defer stop()
	began := time.Now()
	p := c.Run(ctx, a.args(c.allowed.Redact, more...), nil, a.variables)
	if why := context.Cause(ctx); why != nil && len(p.Out) == 0 {
		return kept{}, why
	}
	r, err := reportOf(p)
	if err != nil {
		return kept{}, err
	}
	k := kept{asked: a, raw: p.Out, line: lineOf(r), masked: r.Redacted, seconds: int(time.Since(began).Seconds()), stale: p.OldVariables}
	k = c.reports.put(k)
	c.log.Say("%s: made report %s of %s, %s", c.tool.Name, k.id, protocol.Clean(r.Target, 200), r.Verdict.Status)
	return k, nil
}

// errOverran is a run that went on past its own limit.
var errOverran = errors.New("the diagnosis went on long after its time limit and was stopped, so there is no report. Try again, or give timeout_seconds a higher value")

// reportOf is the report a run wrote, or why there is none. The order is the
// order of what can be known: whether anything ran, whether it wrote anything,
// and only then what it wrote.
func reportOf(p child.Process) (document.Report, error) {
	none := func(format string, args ...any) (document.Report, error) {
		return document.Report{}, fmt.Errorf(format, args...)
	}
	switch code := exitcode.Code(p.Code); {
	case p.Missing:
		return none("%s is not there any more. Cert Doctor may have been moved, updated or removed since this app started. Close the assistant app, open it again and try once more", p.Program)
	case p.StartFailed != nil:
		return none("the system did not start %s: %w", p.Program, p.StartFailed)
	case p.OutTooLong:
		return none("the answer is longer than %d MiB, which is more than Cert Doctor writes", child.MaxDocument>>20)
	case len(p.Out) == 0 && (code == exitcode.Usage || code == exitcode.Config):
		return none("%s", printed(p))
	case len(p.Out) == 0:
		return none("Cert Doctor ended without a report (exit code %d, %s). It said: %s", p.Code, code.Name(), printed(p))
	}
	head, err := document.ReadHead(p.Out)
	if err != nil {
		return none("what Cert Doctor wrote is not a report")
	}
	if head.Schema != document.SchemaVersion {
		return none("the report is written in version %s of its format, and this server reads version %s. Cert Doctor was probably updated while the assistant app was open. "+
			"Close the app, open it again and try once more", protocol.Clean(head.Schema, 20), document.SchemaVersion)
	}
	r, err := document.Decode(p.Out)
	if err != nil {
		return none("what Cert Doctor wrote is not a report")
	}
	return r, nil
}

// longestPrinted is how much of what a run printed is handed on. A refusal is a
// sentence or two.
const longestPrinted = 1500

// printed is what a run said on standard error, without the name it begins its
// lines with. The command line masks credentials in it before it writes it.
func printed(p child.Process) string {
	text := strings.TrimSpace(strings.ReplaceAll(string(p.Printed), "certdoctor: ", ""))
	if text == "" {
		return "nothing"
	}
	return protocol.Clean(strings.Join(strings.Fields(text), " "), longestPrinted)
}

// waiting tells how a run is going until the function it answers is called. A
// run says nothing before it ends, so what can be told is the time.
func waiting(tell protocol.Progress, done, total int, a asked) {
	tell(float64(done), float64(total), fmt.Sprintf("diagnosing %s, at most %d s", protocol.Clean(a.host, 253), a.seconds))
}

func diagnose(ctx context.Context, c *call, in diagnoseInput) (any, error) {
	a, err := c.asks(in.Address, in.options)
	if err != nil {
		return nil, err
	}
	return c.job(ctx, []asked{a}, func(ctx context.Context, tell protocol.Progress) (any, error) {
		waiting(tell, 0, 1, a)
		k, err := c.run(ctx, a)
		if err != nil {
			return nil, err
		}
		return c.summary(k)
	})
}

// Many is what several diagnoses came to, in the order they were asked for.
type Many struct {
	Reports []ManyLine `json:"reports"`
	Next    string     `json:"next"`
}

// ManyLine is one of them: its report, or why there is none.
type ManyLine struct {
	ReportLine
	Failed string `json:"failed,omitempty"`
}

func diagnoseMany(ctx context.Context, c *call, in manyInput) (any, error) {
	if len(in.Addresses) == 0 || len(in.Addresses) > mostAddresses {
		return nil, fmt.Errorf("a call takes 1 to %d addresses, and this one has %d", mostAddresses, len(in.Addresses))
	}
	// All of them are read before the first is asked, so a list with a mistake
	// in it costs a second and not a quarter of an hour.
	all := make([]asked, len(in.Addresses))
	for i, address := range in.Addresses {
		a, err := c.asks(address, in.options)
		if err != nil {
			return nil, fmt.Errorf("addresses[%d]: %w. None was diagnosed", i, err)
		}
		all[i] = a
	}
	return c.job(ctx, all, func(ctx context.Context, tell protocol.Progress) (any, error) {
		out := Many{Next: "Call read_report with a report's id for the details."}
		for i, a := range all {
			waiting(tell, i, len(all), a)
			k, err := c.run(ctx, a)
			switch {
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case err != nil:
				out.Reports = append(out.Reports, ManyLine{ReportLine{Address: protocol.Clean(a.host, longestHost)}, c.told(err)})
			default:
				out.Reports = append(out.Reports, ManyLine{ReportLine: k.shown()})
			}
		}
		return out, nil
	})
}

// Again is a diagnosis made once more, beside what it changed.
type Again struct {
	Summary Summary `json:"summary"`
	Changes Changes `json:"changes"`
}

func checkAgain(ctx context.Context, c *call, in againInput) (any, error) {
	was, err := c.report(in.Report)
	if err != nil {
		return nil, err
	}
	if was.asked.address == "" {
		return nil, fmt.Errorf("the report %s was opened from a file, so how it was asked for is not known. Call diagnose with its address", was.id)
	}
	o := options{Timeout: was.asked.seconds, Script: was.asked.script, Variables: was.asked.variables}
	if in.Variables != nil {
		o.Variables = in.Variables
	}
	a, err := c.asks(was.asked.address, o)
	if err != nil {
		return nil, err
	}
	return c.job(ctx, []asked{a}, func(ctx context.Context, tell protocol.Progress) (any, error) {
		waiting(tell, 0, 1, a)
		is, err := c.run(ctx, a)
		if err != nil {
			return nil, err
		}
		s, err := c.summary(is)
		if err != nil {
			return nil, err
		}
		changes, err := changesOf(was, is)
		return Again{Summary: s, Changes: changes}, err
	})
}

// names are the names of the variables a run was given, in order.
func (a asked) names() []string { return slices.Sorted(maps.Keys(a.variables)) }
