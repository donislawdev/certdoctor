package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// THE FILES (ADR195 decision 3). An assistant gives a bare name and never a
// path. The folder is the one the person opened, nothing is written over, and
// what is read is read by the command line, which takes only an ordinary file of
// this computer (internal/adapter/file).

// placed is an error of the folder as an assistant may read it. It names the
// folder, and so the person's account, which they may have asked to be masked.
func (c *call) placed(err error) error {
	if err == nil || !c.allowed.Redact {
		return err
	}
	return errors.New("the folder open to assistants or a file in it cannot be used. Ask the person to run certdoctor mcp status and to open the folder again")
}

// longestName is the longest name of a file an assistant may give.
const longestName = 100

// isFileName is whether a name is one an assistant may give: letters, digits,
// spaces, dots, hyphens and underscores, so it can be no path, no stream of
// another file and no name a shell reads as something else.
//
// CON, NUL and their like are refused with any ending, because Windows opens a
// device for them and not a file. Source: "Naming Files, Paths, and Namespaces",
// https://learn.microsoft.com/windows/win32/fileio/naming-a-file, read
// 2026-12-29.
func isFileName(name string) bool {
	if name == "" || len(name) > longestName || strings.Trim(name, ". ") != name || strings.HasPrefix(name, "-") {
		return false
	}
	if strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune(" ._-", r)
	}) {
		return false
	}
	first, _, _ := strings.Cut(strings.ToUpper(name), ".")
	switch first = strings.TrimSpace(first); first {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	port, number := strings.TrimRight(first, "0123456789"), strings.TrimLeft(first, "COMLPT")
	return port != "COM" && port != "LPT" || len(number) != 1
}

// errName is a name that is not taken.
var errName = fmt.Errorf("file takes the name of a file and no folder: letters without accents, digits, spaces, dots, hyphens and underscores, "+
	"at most %d of them, not starting with a hyphen or a dot, and no name Windows keeps for itself, such as CON", longestName)

// withEnding is a name with the ending of what is in the file, added when it has
// another.
func withEnding(name, ending string) (string, error) {
	if !strings.HasSuffix(strings.ToLower(name), ending) {
		name += ending
	}
	if !isFileName(name) {
		return "", errName
	}
	return name, nil
}

// formats are what a report can be saved as, with the ending of the file. The
// words are those of --format.
var formats = map[string]string{"html": ".html", "md": ".md", "json": ".json", "ticket": ".md", "terminal": ".txt"}

type saveInput struct {
	Report string `json:"report" need:"" says:"The id of the report to save, such as r1."`
	File   string `json:"file" need:"" says:"The name of the new file, without a folder, such as shop-2026-12-29.html. It is saved in the folder the person opened to assistants."`
	Format string `json:"format" one:"html,md,json,ticket,terminal" says:"html (the default) is a page for people, md is Markdown, json is the whole report for programs and can be opened again, ticket is a short text for a support ticket, terminal is the page as a terminal shows it."`
}

// Saved is a file this server made.
type Saved struct {
	File string `json:"file"`
	// Path is where it is, left out while the person asks for masked reports,
	// because it may hold their account name.
	Path  string `json:"path,omitempty"`
	Bytes int    `json:"bytes,omitzero"`
	Note  string `json:"note,omitempty"`
}

func saveReport(ctx context.Context, c *call, in saveInput) (any, error) {
	k, err := c.report(in.Report)
	if err != nil {
		return nil, err
	}
	if in.Format == "" {
		in.Format = "html"
	}
	name, err := withEnding(in.File, formats[in.Format])
	if err != nil {
		return nil, err
	}
	page, err := c.rewritten(ctx, k, in.Format)
	if err != nil {
		return nil, err
	}
	path, err := c.Folder.Save(c.allowed.Folder, name, page)
	if err != nil {
		return nil, fmt.Errorf("%s was not saved, because %w", name, c.placed(err))
	}
	c.log.Say("%s: saved the report %s as %s", c.tool.Name, k.id, name)
	saved := Saved{File: name, Bytes: len(page)}
	if !c.allowed.Redact {
		saved.Path = path
	}
	if !k.masked {
		saved.Note = "It holds host names and paths of this computer. If it goes to somebody outside, tell the person first."
	}
	return saved, nil
}

// rewritten is a kept report in another format, written by the command line from
// the very bytes it wrote the first time.
func (c *call) rewritten(ctx context.Context, k kept, format string) ([]byte, error) {
	if format == "json" {
		return k.raw, nil
	}
	return c.quick(ctx, []string{"--from=-", "--format=" + format, "--no-color"}, k.raw)
}

// quick runs the command line for something that connects nowhere and takes a
// moment, and answers what it wrote.
func (c *call) quick(ctx context.Context, args []string, input []byte) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, child.Grace)
	defer stop()
	p := c.Run(ctx, args, input, nil)
	switch {
	case ctx.Err() != nil && len(p.Out) == 0:
		return nil, errors.New("it took too long and was stopped")
	case p.Missing, p.StartFailed != nil, p.OutTooLong:
		_, err := reportOf(p)
		return nil, err
	case len(p.Printed) > 0 && p.Code != exitcode.OK.Int():
		return nil, errors.New(printed(p))
	case p.Code != exitcode.OK.Int() || len(p.Out) == 0:
		return nil, fmt.Errorf("the certdoctor command ended with exit code %d and said nothing", p.Code)
	}
	return p.Out, nil
}

type ticketInput struct {
	Report string `json:"report" need:"" says:"The id of the report, such as r1."`
}

// Ticket is a report as a text for a support ticket.
type Ticket struct {
	Text string `json:"text"`
	Note string `json:"note,omitempty"`
}

func writeTicket(ctx context.Context, c *call, in ticketInput) (any, error) {
	k, err := c.report(in.Report)
	if err != nil {
		return nil, err
	}
	text, err := c.rewritten(ctx, k, "ticket")
	if err != nil {
		return nil, err
	}
	t := Ticket{Text: string(text)}
	if !k.masked {
		t.Note = "It holds host names and paths of this computer. If the ticket goes outside the company, tell the person first."
	}
	return t, nil
}

type openInput struct {
	File string `json:"file" need:"" says:"The name of a report saved with --json or by save_report as json, in the folder the person opened to assistants. list_reports lists the files there."`
}

func openReport(ctx context.Context, c *call, in openInput) (any, error) {
	path, err := c.inTheFolder(in.File)
	if err != nil {
		return nil, err
	}
	raw, err := c.quick(ctx, []string{"--from=" + path, "--json"}, nil)
	if err != nil {
		// The assistant gave a name and not a path, so it is told of the name.
		return nil, errors.New(strings.ReplaceAll(err.Error(), path, in.File))
	}
	r, err := reportOf(child.Process{Out: raw})
	if err != nil {
		return nil, err
	}
	k := kept{file: in.File, raw: raw, line: lineOf(r), masked: r.Redacted, seconds: int(r.DurationMS / 1000)}
	if err := c.mayRead(k); err != nil {
		return nil, fmt.Errorf("%s holds host names and paths, and the person using this computer asks for reports without them", in.File)
	}
	return c.summary(c.reports.put(k))
}

// inTheFolder is the path of a file the person's folder holds.
func (c *call) inTheFolder(name string) (string, error) {
	if !isFileName(name) {
		return "", errName
	}
	path, vacant, err := c.Folder.Place(c.allowed.Folder, name)
	if err != nil {
		return "", c.placed(err)
	}
	if vacant {
		return "", fmt.Errorf("the folder open to assistants has no file %s. list_reports lists what is there", name)
	}
	return path, nil
}

// newInTheFolder is the path of a file the person's folder does not hold yet.
func (c *call) newInTheFolder(name string) (string, error) {
	path, vacant, err := c.Folder.Place(c.allowed.Folder, name)
	if err != nil {
		return "", c.placed(err)
	}
	if !vacant {
		return "", fmt.Errorf("%s was not saved, because something is already there. Give another name", name)
	}
	return path, nil
}

type certificateInput struct {
	Report string `json:"report" need:"" says:"The id of a report whose commands wait for a certificate, such as r1."`
	File   string `json:"file" need:"" says:"The name of the new file, without a folder, such as company-root.pem. It is saved in the folder the person opened to assistants."`
}

// SavedCertificate is the certificate of an authority as a file, and the report
// whose commands name it.
type SavedCertificate struct {
	Saved   Saved   `json:"saved"`
	Summary Summary `json:"summary"`
}

// saveCertificate makes the report again with --save-ca. The certificate comes
// from a store of this computer that trusts the server already, never from the
// server (ADR166), and the commands of the new report carry the file's path.
//
// THIS COMPUTER AS IT IS, which is why a report made with variables of the
// assistant's own is refused: NODE_EXTRA_CA_CERTS set for one run makes any file
// a store that "trusts the server already", and the commands would then install
// an authority nobody here trusts.
//
// The name is looked at before the wait for a turn, so a mistake is told at
// once, and again when the turn came: an earlier call may have taken it, and the
// command line replaces a file that is one certificate. What is left is another
// program that takes the same name in the seconds of the run.
func saveCertificate(ctx context.Context, c *call, in certificateInput) (any, error) {
	k, err := c.report(in.Report)
	if err != nil {
		return nil, err
	}
	if k.asked.address == "" {
		return nil, fmt.Errorf("the report %s was opened from a file, so how it was asked for is not known. Call diagnose with its address first", k.id)
	}
	if with := k.asked.trusts(); len(with) > 0 {
		return nil, fmt.Errorf("no certificate is saved from the report %s, because it was made with %s set for that run alone, so what it says about trust is not how this computer is set up. "+
			"Diagnose the address without that and save from the new report", k.id, strings.Join(with, ", "))
	}
	name, err := withEnding(in.File, ".pem")
	if err != nil {
		return nil, err
	}
	path, err := c.newInTheFolder(name)
	if err != nil {
		return nil, err
	}
	a, err := c.asks(k.asked.address, options{Timeout: k.asked.seconds, Script: k.asked.script, Variables: k.asked.variables})
	if err != nil {
		return nil, err
	}
	return c.job(ctx, []asked{a}, c.savedBy(a, name, path))
}

// savedBy is the work of saving a certificate: the run a, which puts it at path.
func (c *call) savedBy(a asked, name, path string) work {
	return func(ctx context.Context, tell protocol.Progress) (any, error) {
		if _, err := c.newInTheFolder(name); err != nil {
			return nil, err
		}
		waiting(tell, 0, 1, a)
		again, err := c.run(ctx, a, "--save-ca="+path)
		if err != nil {
			return nil, err
		}
		s, err := c.summary(again)
		if err != nil {
			return nil, err
		}
		if _, vacant, err := c.Folder.Place(c.allowed.Folder, name); err != nil || vacant {
			why := "No certificate was saved."
			if len(s.Notes) > 0 {
				why = s.Notes[0]
			}
			return nil, fmt.Errorf("%s The report of this run is %s", why, s.Report)
		}
		saved := Saved{File: name, Note: "The commands in the part commands of the report " + s.Report + " name this file."}
		if s.Commands == 0 {
			saved.Note = "The report " + s.Report + " has no commands, so nothing on this computer waits for this file."
		}
		if !c.allowed.Redact {
			saved.Path = path
		}
		return SavedCertificate{Saved: saved, Summary: s}, nil
	}
}
