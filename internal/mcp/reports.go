package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/document"
	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// kept is a report this connection can read: the document as it was written,
// and what is told of it in a list. The document is read again for every
// question, because a report as Go values takes ten times its room.
type kept struct {
	id string
	// asked is how it was made. Its address is empty for a report opened from a
	// file, and file is that file's name.
	asked asked
	file  string
	raw   []byte
	line  ReportLine
	// masked is whether host names and the account name are masked in it.
	masked  bool
	seconds int
	// stale is whether the run may have been given a value of a variable from
	// before the person changed it.
	stale bool
}

// ReportLine is a report as a list shows it.
type ReportLine struct {
	Report  string `json:"report,omitempty"`
	Address string `json:"address"`
	// Host is the host the assistant asked about, in a report that masks it. It
	// knows that name already, and without it three masked reports of three
	// servers would all be about [host-1].
	Host    string `json:"asked_about,omitempty"`
	Started string `json:"started,omitempty"`
	Result  string `json:"result,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	// With are the names of the variables the run was given for a check.
	With []string `json:"with_variables,omitempty"`
	File string   `json:"file,omitempty"`
}

// lineOf is what a list shows of a report. The address is the report's own, in
// which the path, the query and any password are masked.
func lineOf(r document.Report) ReportLine {
	return ReportLine{Address: cut(r.Target), Started: toTheSecond(r.StartedAt), Result: string(r.Verdict.Status), Verdict: cut(r.Verdict.Sentence)}
}

// toTheSecond is a time of a report without the part of a second.
func toTheSecond(at string) string {
	if whole, _, found := strings.Cut(at, "."); found {
		return whole + "Z"
	}
	return at
}

// shown is the line with what the shelf knows of the report.
func (k kept) shown() ReportLine {
	line := k.line
	line.Report, line.With, line.File = k.id, k.asked.names(), k.file
	if k.masked {
		line.Host = protocol.Clean(k.asked.host, longestHost)
	}
	return line
}

// report is a kept report by its id, when the person lets it be read now.
func (c *call) report(id string) (kept, error) {
	all := c.reports.list()
	known := make([]string, len(all))
	for i, k := range all {
		if k.id == id {
			return k, c.mayRead(k)
		}
		known[i] = k.id
	}
	return kept{}, fmt.Errorf("there is no report %q here. The reports of this connection: %s. A report is kept until the assistant app closes this server, and only the newest %d are",
		protocol.Clean(id, 20), orNone(known), keptReports)
}

// mayRead holds an earlier report to what the person allows now: one with host
// names in it is not read once they asked for masked ones.
func (c *call) mayRead(k kept) error {
	if c.allowed.Redact && !k.masked {
		return fmt.Errorf("the report %s holds host names and paths, and the person using this computer now asks for reports without them. Diagnose the address again for a masked one", k.id)
	}
	return nil
}

// opened is a report by its id, read.
func (c *call) opened(id string) (kept, document.Report, error) {
	k, err := c.report(id)
	if err != nil {
		return kept{}, document.Report{}, err
	}
	r, err := document.Decode(k.raw)
	return k, r, err
}

// Summary is a report in short: the result, what each layer says, and how the
// programs of this computer stand.
type Summary struct {
	Report    string      `json:"report"`
	Address   string      `json:"address"`
	Host      string      `json:"asked_about,omitempty"`
	Started   string      `json:"started"`
	Seconds   int         `json:"seconds"`
	Result    string      `json:"result"`
	Verdict   string      `json:"verdict"`
	ExitCode  int         `json:"exit_code"`
	DecidedBy string      `json:"decided_by,omitempty"`
	Layers    []LayerLine `json:"layers"`
	Stores    *StoreCount `json:"trust_stores,omitempty"`
	// PastProxy are the programs that go straight to the server although this
	// computer names a proxy.
	PastProxy []string `json:"past_the_proxy,omitempty"`
	// Commands is how many commands the report has for the person to run.
	Commands int      `json:"commands,omitzero"`
	With     []string `json:"with_variables,omitempty"`
	File     string   `json:"file,omitempty"`
	Masked   bool     `json:"masked,omitzero"`
	Notes    []string `json:"notes,omitempty"`
	Next     string   `json:"next"`
}

// LayerLine is one layer in short.
type LayerLine struct {
	Layer  string `json:"layer"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Says   string `json:"says,omitempty"`
}

// StoreCount is how the trust stores of this computer answered.
type StoreCount struct {
	Trust         int `json:"trust_the_server"`
	Refuse        int `json:"do_not_trust_it"`
	NotAssessed   int `json:"not_assessed"`
	ChecksNothing int `json:"check_no_certificate"`
	// Without are the ones that do not trust it, by program and path.
	Without []string `json:"without_trust,omitempty"`
}

// summary is a kept report in short.
func (c *call) summary(k kept) (Summary, error) {
	r, err := document.Decode(k.raw)
	if err != nil {
		return Summary{}, err
	}
	line := k.shown()
	s := Summary{
		Report: k.id, Address: line.Address, Host: line.Host, Started: line.Started, Seconds: k.seconds, Result: line.Result, Verdict: cut(r.Verdict.Sentence),
		ExitCode: r.Verdict.ExitCode, DecidedBy: r.Verdict.Layer, With: line.With, File: k.file, Masked: k.masked,
		Next: "read_report has the details. Its part \"commands\" holds the commands that repair what was found, for the person to run.",
	}
	for _, l := range r.Layers {
		s.Layers = append(s.Layers, LayerLine{Layer: l.ID, Name: l.Name, Status: string(l.Status), Reason: l.Reason, Says: cut(l.Detail)})
		s.Commands += l.ToRun().Count()
		for _, p := range l.Programs {
			if p.Way == document.WayPast {
				s.PastProxy = append(s.PastProxy, p.Name)
			}
			if p.Command != "" {
				s.Commands++
			}
		}
		if len(l.Stores) > 0 {
			s.Stores = countStores(l.Stores)
		}
	}
	if s.Commands == 0 {
		s.Next = "read_report has the details."
	}
	s.Notes = c.notesOn(k, r)
	return s, nil
}

// mostWithout is how many stores without trust a summary names.
const mostWithout = 12

func countStores(stores []document.Store) *StoreCount {
	var n StoreCount
	for _, s := range stores {
		switch s.Trust {
		case document.TrustYes:
			n.Trust++
		case document.TrustUnchecked:
			n.ChecksNothing++
		case document.TrustNotAssessed:
			n.NotAssessed++
		case document.TrustNo:
			n.Refuse++
			if n.Refuse <= mostWithout {
				n.Without = append(n.Without, cut(s.Runtime+" "+s.Instance))
			}
		}
	}
	if more := n.Refuse - mostWithout; more > 0 {
		n.Without = append(n.Without, fmt.Sprintf("and %d more", more))
	}
	return &n
}

// notesOn are what a model has to know about a report before it draws a
// conclusion from it.
func (c *call) notesOn(k kept, r document.Report) []string {
	var notes []string
	if r.Unsaved != "" {
		notes = append(notes, "No certificate was saved: "+cut(r.Unsaved))
	}
	if k.file != "" {
		return notes
	}
	if with := k.asked.trusts(); len(with) > 0 {
		notes = append(notes, "This run had "+strings.Join(with, ", ")+" set for it alone. What it says about trust is how things would stand with that, and not how they stand on this computer now.")
	}
	if k.stale {
		notes = append(notes, "A variable of this account may have changed since the assistant app was opened, and this run may have had its old value. "+
			"If the person has just changed one, give it in with_variables, or have them close the app and open it again.")
	}
	if c.System != "windows" && !anyVariable(r) {
		notes = append(notes, "No variable about proxies or trust reached this run. On this system an assistant app often keeps back the ones a terminal has. "+
			"If the person's terminal has HTTPS_PROXY, NODE_EXTRA_CA_CERTS or another of them, give it in with_variables, or have them run certdoctor in that terminal.")
	}
	return notes
}

// anyVariable is whether the run saw any of the variables it reads.
func anyVariable(r document.Report) bool {
	return slices.ContainsFunc(r.Layers, func(l document.Layer) bool {
		return slices.ContainsFunc(l.Findings, func(f document.Finding) bool { return f.Variable != nil && f.Variable.Set })
	})
}

type noInput struct{}

// Reports is every report of a connection, and the files a person's folder
// holds that could be opened.
type Reports struct {
	Reports []ReportLine `json:"reports"`
	// Files are the names in the folder open to assistants.
	Files []string `json:"files_in_the_folder,omitempty"`
	More  string   `json:"more,omitempty"`
}

// mostFiles is how many names of the folder are listed.
const mostFiles = 100

func listReports(_ context.Context, c *call, _ noInput) (any, error) {
	out := Reports{Reports: []ReportLine{}}
	for _, k := range c.reports.list() {
		if c.mayRead(k) == nil {
			out.Reports = append(out.Reports, k.shown())
		}
	}
	if hidden := len(c.reports.list()) - len(out.Reports); hidden > 0 {
		out.More = fmt.Sprintf("%d more hold host names, and the person now asks for reports without them.", hidden)
	}
	if c.allowed.Folder == "" {
		return out, nil
	}
	names, err := c.Folder.Names(c.allowed.Folder)
	if err != nil {
		return nil, c.placed(err)
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !isFileName(name) })
	if len(names) > mostFiles {
		out.More = strings.TrimSpace(fmt.Sprintf("%s The folder holds %d more files.", out.More, len(names)-mostFiles))
		names = names[:mostFiles]
	}
	out.Files = names
	return out, nil
}

type compareInput struct {
	Earlier string `json:"earlier" need:"" says:"The id of the report made first, such as r1."`
	Later   string `json:"later" need:"" says:"The id of the report made second, such as r2."`
}

// Changes is what differs between two reports.
type Changes struct {
	// Nothing says that the later report comes to the same as the earlier one.
	Nothing bool   `json:"nothing_changed"`
	Was     string `json:"result_was"`
	Is      string `json:"result_is"`
	// Another says that every status is the same and the verdict still gives
	// another cause.
	Another     bool           `json:"another_cause,omitzero"`
	Verdict     string         `json:"verdict_is,omitempty"`
	Layers      []Changed      `json:"layers,omitempty"`
	Stores      []Changed      `json:"trust_stores,omitempty"`
	Programs    []Changed      `json:"programs,omitempty"`
	Certificate *NewServerCert `json:"server_certificate,omitempty"`
	Note        string         `json:"note,omitempty"`
}

// Changed is one thing with another answer. Was is empty for what the earlier
// run did not find, and Is for what the later one did not.
type Changed struct {
	What string `json:"what"`
	Was  string `json:"was,omitempty"`
	Is   string `json:"is,omitempty"`
}

// NewServerCert is another certificate of the server.
type NewServerCert struct {
	Was CertificateLine `json:"was"`
	Is  CertificateLine `json:"is"`
}

func compareReports(_ context.Context, c *call, in compareInput) (any, error) {
	was, err := c.report(in.Earlier)
	if err != nil {
		return nil, err
	}
	is, err := c.report(in.Later)
	if err != nil {
		return nil, err
	}
	changes, err := changesOf(was, is)
	if err == nil {
		changes.Note = strings.TrimSpace(aboutOneAddress(was, is) + " " + changes.Note)
	}
	return changes, err
}

// aboutOneAddress is what to know before two reports are compared when they are
// not about one address, or when that cannot be told: two masked reports both
// say [host-1], whatever the hosts were.
func aboutOneAddress(was, is kept) string {
	known := was.asked.host != "" && is.asked.host != ""
	switch {
	case was.line.Address != is.line.Address, known && was.asked.host != is.asked.host:
		return "The two reports are about different addresses, so what differs may be the addresses and nothing on this computer."
	case was.masked && is.masked && !known && was.id != is.id:
		return "Both reports mask the host, and one was opened from a file, so whether they are about one address cannot be told."
	}
	return ""
}

func changesOf(was, is kept) (Changes, error) {
	a, errA := document.Decode(was.raw)
	b, errB := document.Decode(is.raw)
	if err := errors.Join(errA, errB); err != nil {
		return Changes{}, err
	}
	d := document.Compare(a, b)
	out := Changes{Nothing: d.Count() == 0, Was: string(d.Was.Status), Is: string(d.Is.Status), Another: d.Reason}
	if d.Reason {
		out.Verdict = cut(d.Is.Sentence)
	}
	for _, l := range d.Layers {
		out.Layers = append(out.Layers, Changed{What: l.Is.ID + " " + l.Is.Name, Was: string(l.Was), Is: string(l.Is.Status)})
	}
	for _, s := range d.Stores {
		out.Stores = append(out.Stores, changed(s.Runtime+" "+s.Instance, trustWord(s.Was), trustWord(s.Is), s.New, s.Gone))
	}
	for _, p := range d.Programs {
		out.Programs = append(out.Programs, changed(p.Name, wayWord(p.Was), wayWord(p.Is), p.New, p.Gone))
	}
	if d.Leaf != nil {
		out.Certificate = &NewServerCert{Was: certificateLine(d.Leaf.Was), Is: certificateLine(d.Leaf.Is)}
	}
	if d.Variable == document.ForShell || d.Variable == document.ForAccount && is.stale {
		out.Note = "The report still gives a command that sets a variable. If the person ran it, this run may not have seen it: give the variable in with_variables to check whether it helps."
	}
	return out, nil
}

func changed(what, was, is string, isNew, gone bool) Changed {
	switch {
	case isNew:
		was = ""
	case gone:
		is = ""
	}
	return Changed{What: cut(what), Was: was, Is: is}
}
