package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/assistants"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/trust"
)

// runAssistants is the path of "certdoctor mcp ...": serve an assistant app, or
// say and change what assistants may do (ADR195).
//
// WITHOUT A WORD AFTER IT, IT SERVES, because that is the line an app is given.
// A person who types the same line has a terminal there and gets the help,
// rather than a program that waits for a protocol to be typed.
func runAssistants(ctx context.Context, args []string, env environment) exitcode.Code {
	if env.assistants == nil {
		return complain(env, &fault{exitcode.Runtime, "this build cannot serve AI assistants"})
	}
	if len(args) == 0 {
		in, err := env.stdin()
		if errors.Is(err, errNothingPiped) {
			return say(env, assistantHelpText())
		}
		if err != nil {
			return complain(env, &fault{exitcode.IO, fmt.Sprintf("standard input could not be read: %v", err)})
		}
		return serveAssistants(ctx, in, env)
	}
	if isHelp(args[0]) {
		return say(env, assistantHelpText())
	}
	run, known := assistantVerbs[args[0]]
	if !known {
		return complain(env, usageFault("%q is not a word mcp knows. %s mcp --help lists them", args[0], toolName))
	}
	text, f := run(args[1:], env)
	if f != nil {
		return complain(env, f)
	}
	return say(env, text)
}

// assistantVerbs are the words after mcp, each with what it does and answers.
var assistantVerbs = map[string]func(args []string, env environment) (string, *fault){
	"allow":  allowAssistants,
	"deny":   denyAssistants,
	"status": assistantStatus,
	"config": assistantSetup,
}

// change edits what is allowed and answers with what it is afterwards.
func (w assistantWorld) change(edit func(p assistants.Permission) assistants.Permission) (string, *fault) {
	again := ""
	p, err := w.store.Change(func(p assistants.Permission, unusable error) (assistants.Permission, error) {
		if unusable != nil {
			again = "The permission that was kept could not be used, so this starts from nothing allowed.\n\n"
		}
		return edit(p), nil
	})
	if err != nil {
		return "", &fault{exitcode.IO, err.Error()}
	}
	return again + w.page(p), nil
}

// allowOptions is the command line of "mcp allow", parsed.
type allowOptions struct {
	only          string
	anyHost       bool
	redact, plain bool
	folder        string
}

// allowances are the words after "mcp allow", each with the switches it takes.
var allowances = map[string][]string{
	"read":     {},
	"diagnose": {"only", "any-host", "redact", "no-redact"},
	"save":     {"folder"},
}

func allowAssistants(args []string, env environment) (string, *fault) {
	if len(args) == 0 {
		return "", usageFault("mcp allow needs one of: read, diagnose, save. %s mcp --help says what each allows", toolName)
	}
	what := args[0]
	takes, known := allowances[what]
	if !known {
		return "", usageFault("mcp allow takes read, diagnose or save, and not %q", what)
	}
	var o allowOptions
	fs := flag.NewFlagSet("mcp allow "+what, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.only, "only", "", "")
	fs.BoolVar(&o.anyHost, "any-host", false, "")
	fs.BoolVar(&o.redact, "redact", false, "")
	fs.BoolVar(&o.plain, "no-redact", false, "")
	fs.StringVar(&o.folder, "folder", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return "", usageFault("%v. %s mcp --help lists the switches", err, toolName)
	}
	if fs.NArg() > 0 {
		return "", usageFault("mcp allow %s does not take %q. %s mcp --help lists what it takes", what, fs.Arg(0), toolName)
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for name := range given {
		if !slices.Contains(takes, name) {
			return "", usageFault("mcp allow %s does not take --%s", what, name)
		}
	}
	w, f := assistantsOf(env)
	if f != nil {
		return "", f
	}
	switch what {
	case "diagnose":
		return w.allowDiagnoses(o, given)
	case "save":
		return w.allowSaving(o)
	}
	return w.change(func(p assistants.Permission) assistants.Permission {
		p.Read = true
		return p
	})
}

// allowDiagnoses turns diagnoses on. What the command does not name stays as it
// was, so allowing them again cannot open a list of hosts without a word.
func (w assistantWorld) allowDiagnoses(o allowOptions, given map[string]bool) (string, *fault) {
	if o.anyHost && given["only"] {
		return "", configFault("--only and --any-host ask for opposite things. Use one of them")
	}
	if o.redact && o.plain {
		return "", configFault("--redact and --no-redact ask for opposite things. Use one of them")
	}
	var hosts []string
	if given["only"] {
		for typed := range strings.SplitSeq(o.only, ",") {
			host, err := assistants.ReadPattern(typed)
			if err != nil {
				return "", configFault("--only cannot take %q, because %v", typed, err)
			}
			hosts = append(hosts, host)
		}
	}
	return w.change(func(p assistants.Permission) assistants.Permission {
		p.Read, p.Diagnose = true, true
		if o.anyHost {
			p.Hosts = nil
		}
		p.Hosts = assistants.With(p.Hosts, hosts)
		p.Redact = (p.Redact || o.redact) && !o.plain
		return p
	})
}

// allowSaving opens a folder.
func (w assistantWorld) allowSaving(o allowOptions) (string, *fault) {
	if o.folder == "" {
		return "", usageFault("mcp allow save needs --folder and a folder made for reports. " +
			"An assistant can save new files there and open the reports in it, and nothing else on the disk")
	}
	folder, err := w.store.Folder(o.folder)
	if err != nil {
		return "", configFault("%v", err)
	}
	return w.change(func(p assistants.Permission) assistants.Permission {
		p.Read, p.Folder = true, folder
		return p
	})
}

// denyAssistants takes back everything, or one thing. The list of hosts and the
// masking stay: they only ever narrow what is allowed, and a person who allows
// diagnoses again later would not notice that they are gone.
func denyAssistants(args []string, env environment) (string, *fault) {
	edits := map[string]func(p *assistants.Permission){
		"":         func(p *assistants.Permission) { p.Read, p.Diagnose, p.Folder = false, false, "" },
		"diagnose": func(p *assistants.Permission) { p.Diagnose = false },
		"save":     func(p *assistants.Permission) { p.Folder = "" },
	}
	edit, known := edits[strings.Join(args, " ")]
	if !known {
		return "", usageFault("mcp deny takes nothing, diagnose or save. Without a word it stops everything")
	}
	w, f := assistantsOf(env)
	if f != nil {
		return "", f
	}
	return w.change(func(p assistants.Permission) assistants.Permission {
		edit(&p)
		return p
	})
}

func assistantStatus(args []string, env environment) (string, *fault) {
	if len(args) > 0 {
		return "", usageFault("mcp status takes nothing after it")
	}
	w, f := assistantsOf(env)
	if f != nil {
		return "", f
	}
	p, err := w.store.Load()
	if err != nil {
		return "", configFault("%v", err)
	}
	return w.page(p), nil
}

// page is what assistants may do, as a person reads it.
func (w assistantWorld) page(p assistants.Permission) string {
	reading, diagnosing, names, saving := "no", "no", "", "no"
	if p.Read {
		reading = "yes"
	}
	hosts := "any address"
	if len(p.Hosts) > 0 {
		hosts = "only " + strings.Join(p.Hosts, ", ")
	}
	switch {
	case p.Diagnose:
		diagnosing = "yes, " + hosts
		names = "shown in reports. --redact with allow diagnose masks them"
		if p.Redact {
			names = "masked in reports, and so is your account name"
		}
	case len(p.Hosts) > 0:
		// Kept while it is off, so it has to be seen while it is off.
		diagnosing = "no. When you allow them again: " + hosts
	}
	if p.Read && p.Folder != "" {
		saving = "yes, only new ones, in " + p.Folder
	}
	var b strings.Builder
	b.WriteString("What AI assistants may do with Cert Doctor on this account:\n\n")
	for _, line := range [][2]string{
		{"decode and read reports", reading}, {"run diagnoses", diagnosing}, {"host names", names}, {"save files", saving},
	} {
		if line[1] != "" {
			fmt.Fprintf(&b, "  %-24s  %s\n", line[0], line[1])
		}
	}
	fmt.Fprintf(&b, "\nKept in %s\n", w.store.Path())
	if !p.Read {
		fmt.Fprintf(&b, "Turn it on with: %s mcp allow diagnose\n", toolName)
		return b.String()
	}
	b.WriteString("It counts from an assistant's next call, with nothing to restart.\n")
	fmt.Fprintf(&b, "Add Cert Doctor to an app with: %s mcp config\n", toolName)
	return b.String()
}

// assistantSetup prints what to paste into an app. The text alone goes to
// standard output, and how to use it beside it, so the text can be piped.
func assistantSetup(args []string, env environment) (string, *fault) {
	if len(args) == 0 {
		return appListText(), nil
	}
	app, known := assistants.AppByID(args[0])
	if !known || len(args) > 1 {
		return "", usageFault("mcp config takes the name of one app: %s", strings.Join(appIDs(), ", "))
	}
	w, f := assistantsOf(env)
	if f != nil {
		return "", f
	}
	program, err := w.program()
	if err != nil {
		return "", &fault{exitcode.Runtime, fmt.Sprintf("the path of this program could not be read: %v", err)}
	}
	windows := env.platform.OS == windowsOS
	text, ok := app.Setup(program, windows, func(path string) (string, bool) { return trust.Quoted(env.platform.OS, path) })
	if !ok {
		return "", configFault("the path of this program holds a character no terminal takes safely: %s. "+
			"Move Cert Doctor to a folder with a plain name", program)
	}
	fmt.Fprintf(env.stderr, "%s\n", app.HowTo())
	if p, err := w.store.Load(); err != nil || !p.Read {
		fmt.Fprintf(env.stderr, "Assistants are allowed nothing yet. Turn it on with: %s mcp allow diagnose\n", toolName)
	}
	fmt.Fprintln(env.stderr)
	return text + "\n", nil
}

func appIDs() []string {
	var ids []string
	for _, a := range assistants.Apps() {
		ids = append(ids, a.ID)
	}
	return ids
}

func appListText() string {
	var b strings.Builder
	b.WriteString("Say which app Cert Doctor is to be added to:\n\n")
	for _, a := range assistants.Apps() {
		fmt.Fprintf(&b, "  %s mcp config %-16s  %s\n", toolName, a.ID, a.Name)
	}
	b.WriteString("\nThe app has to run on this computer. One that reaches its servers over the internet\n")
	b.WriteString("cannot use Cert Doctor, because it opens no port.\n")
	return b.String()
}

// assistantHelpText is what "certdoctor mcp --help" prints.
func assistantHelpText() string {
	return strings.ReplaceAll(`certdoctor mcp - let AI assistants on this computer use Cert Doctor

  Claude, Copilot, Codex, Gemini and other apps that speak the Model Context
  Protocol can then diagnose an address, read the report and tell you what to
  run. They change nothing on this computer themselves. It is off until you
  turn it on, and what you allow here counts for every app on this account.

TURN IT ON
  certdoctor mcp allow diagnose
      run diagnoses, decode certificates and tokens, read reports
      --only <host>[,<host>]  only these hosts, such as *.example.com
      --any-host              any address again
      --redact                mask host names and your account name in reports
      --no-redact             show them again
  certdoctor mcp allow read
      only decode what they are given and read reports, with no connection
  certdoctor mcp allow save --folder <folder>
      save new files in this one folder and open the reports in it

ADD IT TO AN APP
  certdoctor mcp config <app>
      what to add to the app's settings. Without a name it lists the apps

SEE IT AND TURN IT OFF
  certdoctor mcp status
  certdoctor mcp deny             stop everything
  certdoctor mcp deny diagnose    stop diagnoses only
  certdoctor mcp deny save        close the folder

An assistant sends what it reads here to the company that runs it. Reports hold
host names and paths of this computer unless you use --redact.

The app starts "certdoctor mcp" by itself and talks to it through standard input
and output. Cert Doctor listens on no port.
`, "certdoctor", toolName)
}
