package model

import "strings"

// The bodies of a finding the window reads, in the document's own names
// (internal/adapter/render/json.go). Only the fields the window shows: a
// field the command line adds reaches nothing here.

type wireVariable struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
	Set   bool    `json:"set"`
}

type wireLookup struct {
	Resolver   *string  `json:"resolver"`
	Addresses  []string `json:"addresses"`
	DurationMS int64    `json:"duration_ms"`
}

type wireConnect struct {
	Port       int   `json:"port"`
	DurationMS int64 `json:"duration_ms"`
}

type wireHandshake struct {
	Completed         bool              `json:"completed"`
	Version           *string           `json:"version"`
	Cipher            *string           `json:"cipher_suite_name"`
	ALPN              *string           `json:"alpn"`
	ClientCertificate *bool             `json:"client_certificate_requested"`
	Chain             []wireCertificate `json:"chain"`
}

type wireCertificate struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	Names       []string `json:"dns_names"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"fingerprint_sha256"`
	Authority   bool     `json:"is_ca"`
}

type wireAuthority struct {
	Issuer          string   `json:"issuer"`
	LeafFingerprint string   `json:"leaf_fingerprint_sha256"`
	HeldBy          []string `json:"trusting_stores"`
	NotHeldBy       []string `json:"refusing_stores"`
	Caveat          string   `json:"caveat"`
	Inspection      *struct {
		Product string `json:"product"`
		By      string `json:"matched_attribute"`
	} `json:"inspection"`
}

type wireProxy struct {
	Selected *struct {
		Address string `json:"address"`
	} `json:"selected"`
	Readings []struct {
		Rule     string `json:"rule"`
		Bypasses bool   `json:"bypasses"`
	} `json:"bypass_rules"`
	Caveats []string `json:"caveats"`
}

type wireScript struct {
	Selected *struct {
		Kind     string `json:"kind"`
		Endpoint string `json:"endpoint"`
	} `json:"selected"`
	Asked   []string `json:"asked"`
	Caveats []string `json:"caveats"`
}

type wireChallenge struct {
	Endpoint string `json:"endpoint"`
	Asked    bool   `json:"asked"`
	Schemes  []struct {
		Scheme string `json:"scheme"`
	} `json:"schemes"`
	Caveats []string `json:"caveats"`
}

// findingOf reads one finding that is not a row of the matrix: its sentence
// and the evidence the window shows under it.
func findingOf(f wireFinding) Finding {
	finding := Finding{Kind: f.Kind, Summary: f.Summary}
	switch {
	case f.Variable != nil:
		finding.Variable = &Variable{Name: f.Variable.Name, Set: f.Variable.Set, Value: text(f.Variable.Value)}
	case f.Lookup != nil:
		finding.Lookup = &Lookup{Resolver: text(f.Lookup.Resolver), Addresses: f.Lookup.Addresses, DurationMS: f.Lookup.DurationMS}
	case f.Connect != nil:
		finding.Connect = &Connect{Port: f.Connect.Port, DurationMS: f.Connect.DurationMS}
	case f.Handshake != nil:
		finding.Handshake = handshakeOf(*f.Handshake)
	case f.Authority != nil:
		finding.Authority = authorityOf(*f.Authority)
	case f.Proxy != nil:
		finding.Proxy, finding.Caveats = proxyOf(*f.Proxy), f.Proxy.Caveats
	case f.Script != nil:
		finding.Script, finding.Caveats = scriptOf(*f.Script), f.Script.Caveats
	case f.Challenge != nil:
		finding.Challenge, finding.Caveats = challengeOf(*f.Challenge), f.Challenge.Caveats
	}
	return finding
}

func handshakeOf(h wireHandshake) *Handshake {
	out := &Handshake{
		Completed: h.Completed, Version: text(h.Version), Cipher: text(h.Cipher), ALPN: text(h.ALPN),
		ClientCertificate: h.ClientCertificate != nil && *h.ClientCertificate,
	}
	for _, c := range h.Chain {
		out.Chain = append(out.Chain, Certificate{
			Subject: c.Subject, Issuer: c.Issuer, Names: c.Names, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
			Fingerprint: c.Fingerprint, Authority: c.Authority,
		})
	}
	return out
}

func authorityOf(a wireAuthority) *Authority {
	out := &Authority{Issuer: a.Issuer, LeafFingerprint: a.LeafFingerprint, HeldBy: a.HeldBy, NotHeldBy: a.NotHeldBy, Caveat: a.Caveat}
	if a.Inspection != nil {
		out.Inspection, out.By = a.Inspection.Product, a.Inspection.By
	}
	return out
}

func proxyOf(p wireProxy) *Proxy {
	out := &Proxy{}
	if p.Selected != nil {
		out.Selected = p.Selected.Address
	}
	for _, r := range p.Readings {
		out.Readings = append(out.Readings, Reading{Rule: r.Rule, Bypasses: r.Bypasses})
	}
	return out
}

// scriptOf reads where a script sends the target: the keyword alone for
// DIRECT, which names no endpoint, and the keyword and the endpoint otherwise.
func scriptOf(s wireScript) *Script {
	out := &Script{Asked: s.Asked}
	if s.Selected != nil {
		out.Selected = strings.TrimSpace(s.Selected.Kind + " " + s.Selected.Endpoint)
	}
	return out
}

func challengeOf(c wireChallenge) *Challenge {
	out := &Challenge{Endpoint: c.Endpoint}
	for _, s := range c.Schemes {
		out.Schemes = append(out.Schemes, s.Scheme)
	}
	return out
}

// text is a string the document may leave null, as the empty string - the
// window shows no row for either.
func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
