package mcp

import (
	"context"
	"fmt"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/machine"
	"github.com/donislawdev/certdoctor/internal/core/status"
	"github.com/donislawdev/certdoctor/internal/core/switches"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// What this program knows about itself, from the registries its help and its
// website are written from.

type explainInput struct {
	Topic string `json:"topic" one:"layers,statuses,reasons,exit_codes,options,variables,programs,tools" says:"What to explain. layers (the default) is the six steps of a diagnosis, statuses is PASS, WARN, FAIL and UNKNOWN, reasons is why something could not be assessed, exit_codes is what a script reads, options is the switches of the certdoctor command, variables is what a run reads and what with_variables takes, programs is whose trust stores are asked, tools is the decoders of the command line."`
}

// Explained is a topic: names and what each means.
type Explained struct {
	Topic string `json:"topic"`
	Terms []Term `json:"terms"`
	Note  string `json:"note,omitempty"`
}

// Term is one name and what it means.
type Term struct {
	Name  string `json:"name"`
	Means string `json:"means,omitempty"`
}

// statusMeanings are the four statuses as a reader of a report needs them.
var statusMeanings = map[status.Status]string{
	status.Pass:    "checked, and it works",
	status.Warn:    "it works, and something about it is worth knowing",
	status.Fail:    "checked, and it does not work",
	status.Unknown: "could not be assessed, with the reason. It is never a quiet PASS, and it is not a failure either",
}

// topic is one thing explain knows: its terms, and what has to be said beside
// them.
type topic struct {
	name, note string
	terms      func(c *call) []Term
}

// topics are all of them, the first being what a call without one gets. The
// schema of the tool names each, and a test holds the two together.
func topics() []topic {
	return []topic{
		{"layers", "A diagnosis walks them in this order. Each says what it found, and the verdict names the one that decides.", func(*call) []Term {
			return termsOf(layer.All, func(id layer.ID) Term { return Term{string(id) + " " + id.Name(), id.Summary()} })
		}},
		{"statuses", "", func(*call) []Term {
			return termsOf(status.All, func(s status.Status) Term { return Term{string(s), statusMeanings[s]} })
		}},
		{"reasons", "Each stands beside an UNKNOWN.", func(*call) []Term {
			return termsOf(status.AllReasons, func(r status.Reason) Term { return Term{string(r), r.Description()} })
		}},
		{"exit_codes", "", func(*call) []Term {
			return termsOf(exitcode.All, func(code exitcode.Code) Term {
				return Term{fmt.Sprintf("%d %s", code.Int(), code.Name()), code.Meaning()}
			})
		}},
		{"options", "The switches of the command certdoctor, for a person or a script. The tools of this server take the ones an assistant can use.", func(*call) []Term {
			return termsOf(switches.All, func(s switches.Switch) Term { return Term{"--" + s.Name, s.Summary} })
		}},
		{"variables", "with_variables takes the ones without a reason beside them. HTTP_PROXY, HTTPS_PROXY and ALL_PROXY name a proxy, NO_PROXY the hosts that go past it, " +
			"and most of the others a file of certificates a program trusts.", func(*call) []Term {
			return termsOf(machine.Variables(), func(name string) Term {
				if why := notForAssistants[name]; why != "" {
					return Term{name, "read by a diagnosis, and not taken by with_variables, because " + why}
				}
				return Term{Name: name}
			})
		}},
		{"programs", "A diagnosis asks each one it finds on this computer whether it trusts the server, and says which file or list the answer comes from.", func(c *call) []Term {
			return termsOf(c.Runtimes, func(name string) Term { return Term{Name: name} })
		}},
		{"tools", "The decoders of \"certdoctor tool\". This server has each of them as a tool of its own.", func(*call) []Term {
			return termsOf(spec.All, func(t spec.Tool) Term { return Term{t.ID, t.Summary} })
		}},
	}
}

func termsOf[T any](list []T, term func(T) Term) []Term {
	out := make([]Term, len(list))
	for i, one := range list {
		out[i] = term(one)
	}
	return out
}

func explain(_ context.Context, c *call, in explainInput) (any, error) {
	all := topics()
	asked := all[max(0, slices.IndexFunc(all, func(t topic) bool { return t.name == in.Topic }))]
	return Explained{Topic: asked.name, Terms: asked.terms(c), Note: asked.note}, nil
}

// Status is what an assistant may do here and now.
type Status struct {
	Version string `json:"version"`
	System  string `json:"system"`
	Allowed Allows `json:"allowed"`
	// Unusable is why the file with the permission does not count.
	Unusable string `json:"unusable,omitempty"`
	Running  string `json:"running,omitempty"`
	ToChange string `json:"to_change"`
}

// Allows is what the person allows.
type Allows struct {
	Read     bool `json:"read"`
	Diagnose bool `json:"diagnose"`
	// Hosts are the only ones a diagnosis may be about. None means any.
	Hosts  []string `json:"only_these_hosts,omitempty"`
	Masked bool     `json:"host_names_masked"`
	Save   bool     `json:"save_files"`
	Folder string   `json:"folder,omitempty"`
}

func getStatus(_ context.Context, c *call, _ noInput) (any, error) {
	p := c.allowed
	s := Status{
		Version: c.Version, System: c.System,
		Allowed: Allows{Read: p.Read, Diagnose: p.Diagnose, Masked: p.Redact, Save: p.Read && p.Folder != ""},
		ToChange: "Only the person can change this, in a terminal: \"certdoctor mcp allow read\", \"certdoctor mcp allow diagnose\", " +
			"\"certdoctor mcp allow save --folder <a folder made for reports>\", and \"certdoctor mcp deny\" to stop it all. " +
			"The window has the same switches under Settings. A change works from the next call.",
	}
	if c.unusable != nil {
		s.Unusable = sentence(c.unusable)
	}
	if p.Read {
		// Names of hosts and of a folder are the person's, so they are told once
		// reading is allowed.
		s.Allowed.Hosts = p.Hosts
		if !p.Redact {
			s.Allowed.Folder = p.Folder
		}
	}
	for _, j := range c.jobs.list() {
		if j.running(nil) {
			s.Running = j.id + ", " + j.tool
		}
	}
	return s, nil
}
