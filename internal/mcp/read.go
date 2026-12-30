package mcp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/donislawdev/certdoctor/internal/document"
)

// The model pays for every byte of an answer and an app may cut a long one, so
// a list is answered a page at a time.
const (
	// pageBytes is about how much of an answer its items take.
	pageBytes = 12 << 10
	// longestText is the longest single text an answer holds. A verdict and a
	// command with two full paths in it fit.
	longestText = 2000
	// mostOfAList is how many entries of a list inside an item are given, such
	// as the names of one certificate.
	mostOfAList = 50
)

// The parts of a report read_report answers with.
const (
	partSummary      = "summary"
	partLayer        = "layer"
	partStores       = "stores"
	partPrograms     = "programs"
	partCommands     = "commands"
	partCertificates = "certificates"
	partNotes        = "notes"
)

type readInput struct {
	Report  string `json:"report" need:"" says:"The id of the report, such as r1."`
	Part    string `json:"part" one:"summary,layer,stores,programs,commands,certificates,notes" says:"What to read. summary (the default) is the result in short, layer is everything one layer found, stores is which programs trust the server, programs is which way each program goes to it and what decides that, commands is what repairs it, certificates is what the server sent and who signed it, notes is what the run says about itself."`
	Layer   string `json:"layer" one:"L0,L1,L2,L3,L4,L5" says:"The layer to read, for the part layer: L0 variables, L1 name resolution, L2 proxy, L3 TCP, L4 TLS, L5 trust stores."`
	Program string `json:"program" says:"Only the rows of this program, for the parts stores and programs, such as git or python."`
	Trust   string `json:"trust" one:"yes,no,not assessed,checks no certificate" says:"Only the stores with this answer, for the part stores."`
	From    int    `json:"from" most:"100000" says:"The number to continue from, when the answer before gave next_from."`
}

// Page is some of the rows of a report, and where the rest start.
type Page struct {
	Report string `json:"report"`
	Part   string `json:"part"`
	Rows   []any  `json:"rows"`
	All    int    `json:"all"`
	// NextFrom is the number to continue from, and absent on the last page.
	NextFrom int    `json:"next_from,omitzero"`
	Note     string `json:"note,omitempty"`
}

func readReport(_ context.Context, c *call, in readInput) (any, error) {
	k, r, err := c.opened(in.Report)
	if err != nil {
		return nil, err
	}
	if in.Part == "" {
		in.Part = partSummary
	}
	if in.Part == partSummary {
		return c.summary(k)
	}
	if in.Part == partLayer && in.Layer == "" {
		return nil, fmt.Errorf("the part layer needs a layer, L0 to L5")
	}
	rows, note := rowsOf(r, in)
	if in.Part == partCommands && k.file != "" && len(rows) > 0 {
		note = "These come from the file " + k.file + ", so they are for the computer that report was made on and are only as good as whoever sent it. " +
			"Diagnose the address here before anybody runs one. " + note
	}
	return pageOf(rows, in, note)
}

// rowsOf are the rows of one part, and what has to be said beside them.
func rowsOf(r document.Report, in readInput) (rows []any, note string) {
	switch in.Part {
	case partLayer:
		return layerRows(r, in.Layer)
	case partStores:
		return storeRows(r, in), ""
	case partPrograms:
		return programRows(r, in), ""
	case partCommands:
		return commandRows(r)
	case partCertificates:
		return certificateRows(r)
	}
	for _, n := range r.Notes {
		rows = append(rows, NoteRow{Layer: n.Layer, Says: cut(n.Says)})
	}
	return rows, ""
}

// pageOf is the rows from the asked one on, as many as fit. The first always
// fits, so a page is never empty while there are rows.
func pageOf(rows []any, in readInput, note string) (Page, error) {
	p := Page{Report: in.Report, Part: in.Part, Rows: []any{}, All: len(rows), Note: note}
	if in.From > len(rows) {
		return Page{}, fmt.Errorf("this part has %d rows, so \"from\" cannot be %d", len(rows), in.From)
	}
	size := 0
	for i, row := range rows[in.From:] {
		text, err := asJSON(row)
		if err != nil {
			return Page{}, err
		}
		if size += len(text); i > 0 && size > pageBytes {
			p.NextFrom = in.From + i
			break
		}
		p.Rows = append(p.Rows, row)
	}
	return p, nil
}

// NoteRow is one note of a run about itself.
type NoteRow struct {
	Layer string `json:"layer,omitempty"`
	Says  string `json:"says"`
}

// FindingRow is one thing a layer found, in the report's own words, and what
// they rest on.
type FindingRow struct {
	Says     string         `json:"says"`
	Evidence map[string]any `json:"evidence,omitempty"`
	Caveats  []string       `json:"caveats,omitempty"`
}

func layerRows(r document.Report, id string) (rows []any, note string) {
	at := slices.IndexFunc(r.Layers, func(l document.Layer) bool { return l.ID == id })
	if at < 0 {
		return nil, "This report has no layer " + id + "."
	}
	l := r.Layers[at]
	for _, f := range l.Findings {
		rows = append(rows, FindingRow{Says: cut(f.Summary), Evidence: evidenceOf(f), Caveats: short(f.Caveats)})
	}
	if len(l.NotSet) > 0 {
		rows = append(rows, FindingRow{Says: "Not set: " + strings.Join(l.NotSet, ", ")})
	}
	says := []string{fmt.Sprintf("%s %s is %s", l.ID, l.Name, l.Status), l.Detail}
	if n := len(l.Stores); n > 0 {
		says = append(says, fmt.Sprintf("its %d trust stores are in the part stores", n))
	}
	if n := len(l.Programs); n > 0 {
		says = append(says, fmt.Sprintf("its %d programs are in the part programs", n))
	}
	return rows, prose(says...)
}

// evidenceOf is what a finding rests on, without the names that hold nothing.
func evidenceOf(f document.Finding) map[string]any {
	out := restsOn(f)
	maps.DeleteFunc(out, func(_ string, value any) bool {
		switch v := reflect.ValueOf(value); v.Kind() {
		case reflect.String, reflect.Slice, reflect.Map:
			return v.Len() == 0
		default:
			// A number and a switch say something as they are, zero too.
			return false
		}
	})
	return out
}

// restsOn is the evidence of a finding under names a model can read. A
// certificate chain is a part of its own.
func restsOn(f document.Finding) map[string]any {
	switch {
	case f.Variable != nil:
		return map[string]any{"variable": f.Variable.Name, "set": f.Variable.Set, "value": cut(f.Variable.Value)}
	case f.Lookup != nil:
		return map[string]any{"resolver": f.Lookup.Resolver, "addresses": short(f.Lookup.Addresses), "ms": f.Lookup.DurationMS}
	case f.Connect != nil:
		return map[string]any{"port": f.Connect.Port, "attempted": f.Connect.Attempted, "ms": f.Connect.DurationMS}
	case f.Handshake != nil:
		h := f.Handshake
		return map[string]any{"completed": h.Completed, "tls_version": h.Version, "cipher": h.Cipher, "alpn": h.ALPN,
			"server_name": h.ServerName, "asked_for_a_client_certificate": h.ClientCertificate, "certificates_sent": len(h.Chain)}
	case f.Authority != nil:
		return authorityOf(*f.Authority)
	case f.Proxy != nil:
		readings := map[string]any{}
		for _, r := range f.Proxy.Readings {
			readings[r.Rule] = r.Bypasses
		}
		return map[string]any{"proxy": f.Proxy.Selected, "goes_past_it_by_the_rules_of": readings}
	case f.Script != nil:
		return map[string]any{"script_answers": f.Script.Selected, "names_the_script_looked_up": short(f.Script.Asked)}
	case f.Challenge != nil:
		return map[string]any{"proxy": f.Challenge.Endpoint, "sign_in_offered": short(f.Challenge.Schemes)}
	}
	return nil
}

func authorityOf(a document.Authority) map[string]any {
	out := map[string]any{"issuer": cut(a.Issuer), "held_by": short(a.HeldBy), "not_held_by": short(a.NotHeldBy)}
	if a.Inspection != "" {
		out["inspection_product"], out["named_in"] = a.Inspection, cut(a.By)
	}
	return out
}

// StoreRow is one trust store of this computer and its answer about the server.
type StoreRow struct {
	Program      string   `json:"program"`
	Path         string   `json:"path"`
	Trusts       string   `json:"trusts"`
	ChosenBy     []string `json:"chosen_by,omitempty"`
	Certificates int      `json:"certificates"`
	HasCommand   bool     `json:"has_a_command,omitzero"`
}

func trustWord(t document.Trust) string {
	switch t {
	case document.TrustYes:
		return "yes"
	case document.TrustNo:
		return "no"
	case document.TrustUnchecked:
		return "checks no certificate"
	case document.TrustNotAssessed:
	}
	return "not assessed"
}

func storeRows(r document.Report, in readInput) (rows []any) {
	for _, l := range r.Layers {
		for _, s := range l.Stores {
			if in.Program != "" && !strings.EqualFold(in.Program, s.Runtime) || in.Trust != "" && in.Trust != trustWord(s.Trust) {
				continue
			}
			rows = append(rows, StoreRow{Program: s.Runtime, Path: cut(s.Instance), Trusts: trustWord(s.Trust), ChosenBy: short(s.ChosenBy),
				Certificates: s.Anchors, HasCommand: s.Command != ""})
		}
	}
	return rows
}

// ProgramRow is the programs that go to the server the same way.
type ProgramRow struct {
	Programs  []string `json:"programs"`
	Goes      string   `json:"goes"`
	DecidedBy string   `json:"decided_by,omitempty"`
	Setting   string   `json:"setting,omitempty"`
	File      string   `json:"file,omitempty"`
	Why       string   `json:"why,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// wayWord is which way a program goes, with the proxy it goes through or past.
func wayWord(p document.Program) string {
	switch p.Way {
	case document.WayProxy:
		return "through the proxy " + cut(p.Proxy)
	case document.WayPast:
		return "straight to the server, past the proxy " + cut(p.Proxy)
	case document.WayDirect:
		return "straight to the server"
	case document.WayUnknown:
	}
	return "not established"
}

func programRows(r document.Report, in readInput) (rows []any) {
	for _, l := range r.Layers {
		for _, g := range document.Groups(l.Programs) {
			if in.Program != "" && !slices.ContainsFunc(g.Names, func(n string) bool { return strings.EqualFold(n, in.Program) }) {
				continue
			}
			rows = append(rows, ProgramRow{Programs: g.Names, Goes: wayWord(g.Program), DecidedBy: g.DecidedBy, Setting: g.Setting,
				File: cut(g.File), Why: cut(g.Why), Notes: short(g.Notes)})
		}
	}
	return rows
}

// CommandRow is one command for the person to run.
type CommandRow struct {
	Command string `json:"command"`
	// For is what is different once it was run.
	For string `json:"for"`
	// Admin says it needs administrator rights, so it goes into a terminal
	// opened with them.
	Admin bool     `json:"needs_administrator"`
	Notes []string `json:"notes,omitempty"`
}

// commandRows are the commands of a report, each once, with who needs which.
func commandRows(r document.Report) (rows []any, note string) {
	fills, saves := []string{}, r.AuthorityToSave()
	for _, l := range r.Layers {
		run := l.ToRun()
		for i, list := range []document.ToRunList{run.Yours, run.Admin} {
			for _, line := range list.Lines {
				rows = append(rows, commandRow(l, line, i == 1))
			}
		}
		fills = append(fills, run.Placeholders...)
		for _, g := range document.Groups(l.Programs) {
			if g.Command != "" {
				rows = append(rows, CommandRow{Command: whole(g.Command), For: "so that " + strings.Join(g.Names, ", ") + " goes through the proxy", Admin: g.NeedsAdmin, Notes: short(some(g.Elevation, g.Caveat))})
			}
		}
	}
	if len(rows) == 0 {
		return nil, "This report has no command: it found nothing that one repairs."
	}
	note = "Show these to the person and let them run them. Cert Doctor changes nothing itself, and neither should you without their word."
	if len(fills) > 0 {
		note += " Fill in " + strings.Join(slices.Compact(slices.Sorted(slices.Values(fills))), ", ") + " first."
	}
	if saves {
		note += " save_certificate saves the certificate they need, and the report it makes has its path filled in."
	}
	return rows, note
}

func commandRow(l document.Layer, line string, admin bool) CommandRow {
	row := CommandRow{Command: whole(line), Admin: admin}
	var stores []string
	for _, s := range l.Stores {
		if s.Command != line {
			continue
		}
		stores = append(stores, s.Runtime+" "+s.Instance)
		for _, says := range some(s.Elevation, s.Caveat) {
			if !slices.Contains(row.Notes, says) {
				row.Notes = append(row.Notes, says)
			}
		}
	}
	row.For, row.Notes = "so that "+strings.Join(short(stores), ", ")+" trusts the server", short(row.Notes)
	return row
}

// CertificateLine is one certificate the server sent.
type CertificateLine struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	Names       []string `json:"names,omitempty"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"sha256"`
	Authority   bool     `json:"is_an_authority,omitzero"`
}

func certificateLine(c document.Certificate) CertificateLine {
	return CertificateLine{Subject: cut(c.Subject), Issuer: cut(c.Issuer), Names: short(c.Names), NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		Fingerprint: c.Fingerprint, Authority: c.Authority}
}

func certificateRows(r document.Report) (rows []any, note string) {
	var found []document.Finding
	for _, l := range r.Layers {
		found = append(found, l.Findings...)
	}
	for _, f := range found {
		if f.Authority != nil {
			note = prose(f.Summary, f.Authority.Caveat)
		}
		if f.Handshake == nil {
			continue
		}
		for _, sent := range f.Handshake.Chain {
			rows = append(rows, certificateLine(sent))
		}
	}
	if len(rows) == 0 {
		return nil, "The server sent no certificate that reached this program."
	}
	return rows, prose("The first is the server's own, the rest are what it sent beside it", note)
}

// cut is a text of at most longestText characters. Nothing else about it is
// changed: a name is a value to use, and a character nobody can see is written
// as an escape on its way out (internal/mcp/protocol).
func cut(text string) string {
	if len(text) <= longestText {
		return text
	}
	if runes := []rune(text); len(runes) > longestText {
		return string(runes[:longestText]) + "..."
	}
	return text
}

// longestCommand is about the most a Windows command prompt takes in one line,
// 8191 characters.
// https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/command-line-string-limitation
const longestCommand = 8191

// whole is a command as it stands or not at all: one with its end cut off is
// another command.
func whole(command string) string {
	if len(command) > longestCommand {
		return "(a command longer than a terminal takes, which is in the report save_report saves)"
	}
	return command
}

// short is the first entries of a list, each cut, and how many more there are.
func short(list []string) []string {
	var out []string
	for i, line := range list {
		if i == mostOfAList {
			return append(out, fmt.Sprintf("and %d more", len(list)-i))
		}
		out = append(out, cut(line))
	}
	return out
}

// prose is what the report says in pieces as sentences, each cut.
func prose(says ...string) string {
	said := some(says...)
	for i, one := range said {
		said[i] = sentence(errors.New(cut(one)))
	}
	return strings.Join(said, " ")
}

// some are the texts that say something.
func some(texts ...string) []string {
	return slices.DeleteFunc(texts, func(t string) bool { return t == "" })
}
