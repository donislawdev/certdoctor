// Package switches is the command line's switches, declared once (ADR121
// point 3). The command line parses with this list and prints its help from
// it, and the window builds its options form from it, so a switch is one entry
// here and neither of the two can offer one the other does not know.
//
// What is here is the contract and nothing else: the names a person types,
// what each takes, and the sentence the help prints for it. How the command
// line stores a value it parsed stays with the command line, and what the
// window calls a switch on its form stays in the window's catalogue of words,
// because those are two presentations of one contract and the contract is the
// part that must not be written twice. Each side holds a test that names every
// switch declared here, so a new one cannot reach one side and be missed by
// the other.
//
// The flag surface is a public contract (docs/15 section 5): a name here is a
// name in somebody's script.
package switches

import (
	"fmt"
	"strconv"
	"strings"
)

// Switch is one switch of the command line.
type Switch struct {
	// Name is the switch as written after two dashes.
	Name string
	// Aliases are additional accepted spellings, written after one dash. They
	// exist for -h, which people type without thinking and which should not
	// end in a usage error.
	Aliases []string
	// Arg is the placeholder the help shows for the value, empty for a switch
	// taking no value.
	Arg string
	// Numeric says the value is a number of seconds, so a value that is not a
	// number can be refused in this program's own words.
	Numeric bool
	// Group is the section of the help the switch is printed in.
	Group string
	// Summary is the sentence the help prints beside the switch.
	Summary string
}

// TakesValue says the switch is followed by a value.
func (s Switch) TakesValue() bool { return s.Arg != "" }

// The two budgets a run is given when nobody names one.
//
// These are the starting proposals from the architecture document and NOBODY
// HAS MEASURED THEM. They are written here with that said out loud, because a
// number in code reads like a measurement to the next person who finds it. The
// sign that the overall one is wrong is a person walking away before the run
// ends. The sign that the layer one is wrong is layers timing out on a healthy
// machine.
const (
	DefaultBudgetSeconds      = 60
	DefaultLayerBudgetSeconds = 10
)

// MinBudgetSeconds is the shortest limit that can actually be honoured.
//
// The other end of a defence against arithmetic, and it fails in the worse
// direction. A duration is a whole number of nanoseconds, so a budget of 1e-30
// seconds truncates to zero - and zero is the documented way of asking for NO
// limit. Somebody typing the strictest budget they could think of got an
// unlimited run, which is the exact opposite of what they asked for and is
// silent about it.
//
// A millisecond is also below what the clock can resolve on some platforms, and
// that is said in the message rather than left as a surprise.
const MinBudgetSeconds = 0.001

// MaxBudgetSeconds caps both budgets at a day.
//
// Not a guess about what anybody wants - a defence against arithmetic. A
// duration is nanoseconds in a signed 64 bit integer, so a budget of 1e300
// seconds overflows into something negative and a run given "an enormous
// timeout" would skip every layer instead. A day is absurdly generous for a
// tool whose own proposal is sixty seconds, and it makes the overflow
// unreachable. Declared here beside the shortest, because the window works out
// a time of its own from what was typed and meets the same arithmetic.
const MaxBudgetSeconds = 86400

// IsBudget says whether typed is a limit --timeout and --probe-timeout take:
// nought for none, or a number of seconds from the shortest to the longest,
// written with a dot. The command line judges its own and says what is wrong
// with one. This is for the window, which keeps a limit as the default of the
// runs to come and has to know that the command line will take it then - and a
// test in cmd/certdoctor holds the two to one answer.
func IsBudget(typed string) bool {
	seconds, err := strconv.ParseFloat(typed, 64)
	return err == nil && (seconds == 0 || seconds >= MinBudgetSeconds && seconds <= MaxBudgetSeconds)
}

// Formats are the values --format accepts, in the order the help names them.
var Formats = []string{"terminal", "json", "md", "html", "ticket"}

// MaxReport is the largest saved report --from reads, in bytes, and so the
// most the window keeps of what a run writes: a report the window drew is one
// it can hand back to be saved. A report is tens of kilobytes - the three in
// internal/gui/model/testdata are 50 to 60 - so this is room for a machine with
// hundreds of stores and still a bound on what a file from somebody else can
// make this program hold in memory.
const MaxReport = 32 << 20

// Group is one section of the help, which every switch names by Group.Name.
type Group struct {
	Name  string
	Title string
	// Note is printed under the title. The one there is says the group's
	// switches are not built, and TestTheGroupTheHelpCallsNotBuiltIsRefused
	// in cmd/certdoctor holds it to what the program does with them, so it
	// comes off the day they work.
	Note string
}

// Groups is the order the groups appear in. Declared rather than derived from
// the switch list so that adding a switch cannot silently reorder the page
// somebody reads every time they forget a flag name. The help prints it, and
// the project website lists the switches by it (cmd/sitefacts).
var Groups = []Group{
	{"input", "WHAT TO EXAMINE", ""},
	{"output", "OUTPUT", ""},
	{"containers", "CONTAINERS", "Not built in this release. Each of these is accepted and refused with the reason."},
	{"channels", "CHANNELS", ""},
	{"budget", "BUDGET", ""},
	{"meta", "META", ""},
}

// All is the whole flag surface, in the order the help presents it.
var All = []Switch{
	{
		Name: "format", Arg: "<" + strings.Join(Formats, "|") + ">", Group: "output",
		Summary: "how to write the report. Defaults to terminal. ticket is a short Markdown extract to paste into a " +
			"ticket or an e-mail: the verdict, the layers that did not pass and the certificates the server sent",
	},
	{
		Name: "json", Group: "output",
		Summary: "the same as --format json",
	},
	{
		Name: "out", Arg: "<path>", Group: "output",
		Summary: "where to write the report. A single dash means standard output, which is the default",
	},
	{
		Name: "redact", Group: "output",
		Summary: "mask host names, and the account name in file paths. Credentials are masked with or without it",
	},
	{
		// ADR166, decided by the owner 2026-12-14.
		Name: "save-ca", Arg: "<path>", Group: "output",
		Summary: "when a trust store on this machine already accepts the server's certificate, save the authority " +
			"it trusts to this file and put the path into the commands that fix the other stores",
	},
	{
		Name: "pac-url", Arg: "<url>", Group: "input",
		Summary: "also read this proxy auto-configuration script and say where it sends the target",
	},
	{
		Name: "from", Arg: "<file>", Group: "input",
		Summary: "instead of a URL: write a report saved earlier with --json again, in the format asked for, " +
			"without running anything. A single dash reads it from standard input",
	},
	{
		Name: "in", Arg: "<container>", Group: "containers",
		Summary: "diagnose from inside a running container",
	},
	{
		Name: "image", Arg: "<image>", Group: "containers",
		Summary: "diagnose from inside a throwaway container built from an image",
	},
	{
		Name: "compare", Arg: "host,container", Group: "containers",
		Summary: "show the host and the container side by side. Needs --in or --image",
	},
	{
		Name: "quiet", Group: "channels",
		Summary: "keep the log on standard error down to failures",
	},
	{
		Name: "verbose", Group: "channels",
		Summary: "say more on standard error about what is happening",
	},
	{
		Name: "no-color", Group: "channels",
		Summary: "never colour the output. NO_COLOR in the environment does the same",
	},
	{
		Name: "timeout", Arg: "<seconds>", Numeric: true, Group: "budget",
		Summary: fmt.Sprintf("limit for the whole run in seconds, at least %g. Zero means no limit. Defaults to %d",
			MinBudgetSeconds, DefaultBudgetSeconds),
	},
	{
		Name: "probe-timeout", Arg: "<seconds>", Numeric: true, Group: "budget",
		Summary: fmt.Sprintf("limit for one layer in seconds, at least %g. Zero means no limit. Defaults to %d",
			MinBudgetSeconds, DefaultLayerBudgetSeconds),
	},
	{
		Name: "version", Group: "meta",
		Summary: "print the version of the tool and of every schema it emits",
	},
	{
		Name: "license", Group: "meta",
		Summary: "print the licence, then the notices of the third party code in this binary",
	},
	{
		Name: "help", Aliases: []string{"h"}, Group: "meta",
		Summary: "print this text",
	},
}

// Named answers the switch called name, and whether there is one.
func Named(name string) (Switch, bool) {
	for _, s := range All {
		if s.Name == name {
			return s, true
		}
	}
	return Switch{}, false
}
