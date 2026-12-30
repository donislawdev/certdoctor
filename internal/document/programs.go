package document

import "slices"

// Program is which way one program goes to the target, and what decides that
// (L2) - ADR191. One for each program a typed command starts.
type Program struct {
	Name string
	Way  Way
	// DecidedBy is the place that settled it, one of the By constants, and
	// Setting and File are the setting in it, where it has a name.
	DecidedBy, Setting, File string
	// Proxy is the proxy the program goes through, or the one it goes past.
	Proxy string
	// NamedBy is the place that names the proxy gone past, and Variable the
	// variable, when that place is one.
	NamedBy, Variable string
	// Why is the report's reason for a way it did not establish.
	Why string
	// Command sends the program through the proxy it goes past, and Caveat is
	// what the report says beside it.
	Command, Caveat string
	NeedsAdmin      bool
	Elevation       string
	// Notes are the report's own sentences about the program.
	Notes []string
}

// Way is which way a program goes, as the window tells them apart.
type Way int

// The ways, in the order the window lists them: what a person has to do
// something about comes first.
const (
	// WayPast is straight to the server while this machine names a proxy.
	WayPast Way = iota
	// WayUnknown is a way the report did not establish.
	WayUnknown
	WayProxy
	// WayDirect is straight to the server with no proxy left unused.
	WayDirect
)

// routeProxy and routeDirect are the report's words for the two ways it
// establishes, and the By constants its words for what decides. Copies, for the
// reason notSetWords gives, held equal to the report's own by the same guard.
const (
	routeProxy  = "proxy"
	routeDirect = "direct"

	ByOwnSettings    = "own_settings"
	ByEnvironment    = "environment"
	BySystemSettings = "system_settings"
	ByScript         = "configuration_script"
	ByNothing        = "nothing"
)

type wireProgram struct {
	Program   string  `json:"program"`
	Route     string  `json:"route"`
	DecidedBy *string `json:"decided_by"`
	Setting   *string `json:"setting"`
	File      *string `json:"setting_file"`
	Proxy     *struct {
		Address string `json:"address"`
	} `json:"proxy"`
	GoesPast *struct {
		NamedBy  string  `json:"named_by"`
		Variable *string `json:"variable"`
		Server   struct {
			Address string `json:"address"`
		} `json:"server"`
	} `json:"goes_past"`
	Detail  *string  `json:"detail"`
	Caveats []string `json:"caveats"`
	Fix     *wireFix `json:"fix"`
}

func programOf(w wireProgram) Program {
	p := Program{Name: w.Program, Way: WayUnknown, DecidedBy: text(w.DecidedBy), Setting: text(w.Setting),
		File: text(w.File), Why: text(w.Detail), Notes: w.Caveats}
	switch {
	case w.Route == routeProxy && w.Proxy != nil:
		p.Way, p.Proxy = WayProxy, w.Proxy.Address
	case w.Route == routeDirect && w.GoesPast != nil:
		p.Way, p.Proxy = WayPast, w.GoesPast.Server.Address
		p.NamedBy, p.Variable = w.GoesPast.NamedBy, text(w.GoesPast.Variable)
	case w.Route == routeDirect:
		p.Way = WayDirect
	}
	if w.Fix != nil {
		p.Command, p.Caveat = w.Fix.Command, text(w.Fix.Caveat)
		p.NeedsAdmin, p.Elevation = w.Fix.Elevated, text(w.Fix.Elevation)
	}
	return p
}

// ProgramGroup is the programs the report says the same of. The Name of its
// Program is the first of them.
type ProgramGroup struct {
	Names []string
	Program
}

// Groups puts the programs that differ in nothing but their names together, as
// the terminal joins them on one line, and the groups in the order of the ways.
//
// A MACHINE WITH A DOZEN PROGRAMS AND NO PROXY says one thing a dozen times
// otherwise, and the one program that goes past the proxy is somewhere among
// them.
func Groups(programs []Program) []ProgramGroup {
	var groups []ProgramGroup
	for _, p := range programs {
		at := slices.IndexFunc(groups, func(g ProgramGroup) bool { return g.saysTheSame(p) })
		if at < 0 {
			at = len(groups)
			groups = append(groups, ProgramGroup{Program: p})
		}
		groups[at].Names = append(groups[at].Names, p.Name)
	}
	slices.SortStableFunc(groups, func(a, b ProgramGroup) int { return int(a.Way) - int(b.Way) })
	return groups
}

// saysTheSame is whether two programs differ in nothing the window shows but
// their names.
func (p Program) saysTheSame(other Program) bool {
	return p.goesTheSame(other) && p.DecidedBy == other.DecidedBy && p.Setting == other.Setting && p.File == other.File &&
		p.NamedBy == other.NamedBy && p.Variable == other.Variable && p.Why == other.Why &&
		p.Command == other.Command && p.Caveat == other.Caveat && p.NeedsAdmin == other.NeedsAdmin &&
		p.Elevation == other.Elevation && slices.Equal(p.Notes, other.Notes)
}

// goesTheSame is whether two rows end at the same place: the same way, and the
// same proxy.
func (p Program) goesTheSame(other Program) bool { return p.Way == other.Way && p.Proxy == other.Proxy }

// ProgramChange is a program that goes another way than in the earlier run, or
// that one of the two runs did not find.
type ProgramChange struct {
	Name    string
	Was, Is Program
	// New is a program the earlier run did not find, and Gone is one this run
	// did not. Was or Is says nothing then.
	New, Gone bool
}

// programs is every program's row.
func (r Report) programs() []Program {
	var all []Program
	for _, l := range r.Layers {
		all = append(all, l.Programs...)
	}
	return all
}

// comparePrograms is the programs that go another way, in the order of this run
// and then the ones it did not find, and the kind of command both runs gave for
// one that still goes past the proxy. A way neither run established is no
// change, as with the stores.
func comparePrograms(was, is []Program) ([]ProgramChange, VariableCommand) {
	if len(was) == 0 || len(is) == 0 {
		return nil, NoVariable
	}
	named := func(list []Program, name string) (Program, bool) {
		if at := slices.IndexFunc(list, func(p Program) bool { return p.Name == name }); at >= 0 {
			return list[at], true
		}
		return Program{}, false
	}
	var changes []ProgramChange
	variable := NoVariable
	for _, p := range is {
		earlier, there := named(was, p.Name)
		if there && !p.goesTheSame(earlier) || !there && p.Way != WayUnknown {
			changes = append(changes, ProgramChange{Name: p.Name, Was: earlier, Is: p, New: !there})
		}
		if kind := variableCommand(p.Command); kind != NoVariable && kind == variableCommand(earlier.Command) {
			variable = kind
		}
	}
	for _, p := range was {
		if _, there := named(is, p.Name); !there && p.Way != WayUnknown {
			changes = append(changes, ProgramChange{Name: p.Name, Was: p, Gone: true})
		}
	}
	return changes, variable
}

// Through is how many programs of both runs went past the proxy and go through
// one now.
func (c Changes) Through() int {
	n := 0
	for _, p := range c.Programs {
		if !p.New && !p.Gone && p.Was.Way == WayPast && p.Is.Way == WayProxy {
			n++
		}
	}
	return n
}
