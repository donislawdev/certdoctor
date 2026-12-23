package model

import (
	"strings"
	"time"
)

// Changes is what differs between two reports of one request: the one on the
// screen and the one before it. The window keeps the earlier report in memory
// and nowhere else, so there is nothing to compare with after it is closed.
//
// WHAT IS COMPARED IS WHAT THE REPORT CONCLUDED - the status of the result and
// of each layer, the answer of each trust store, and which certificate the
// server sent. Its sentences are not: they carry times and counts, so two runs
// that found the same thing seldom say it in the same words, and a list of
// those would hide the one line a person ran the diagnosis again for.
type Changes struct {
	// Then and Now are when the two runs began, by the window's clock.
	Then, Now time.Time
	// Was and Is are the two results. Their statuses are often the same.
	Was, Is Verdict
	Layers  []LayerChange
	Stores  []StoreChange
	// Leaf is the server's own certificate then and now, or nil when it is
	// the same one or a run did not get one.
	Leaf *LeafChange
	// Variable is the kind of command that both runs gave for a store that
	// still does not trust the server, when it is one whose effect this window
	// cannot see - so it may have been run and have worked.
	Variable VariableCommand
}

// LayerChange is a layer whose status is another one.
type LayerChange struct {
	Was Status
	Is  Layer
}

// StoreChange is a trust store whose answer is another one, or that one of
// the two runs did not find.
type StoreChange struct {
	Runtime, Instance string
	Was, Is           Trust
	// New is a store the earlier run did not find, and Gone is one this run
	// did not. Was or Is says nothing then.
	New, Gone bool
}

// LeafChange is the server's own certificate in the two runs.
type LeafChange struct{ Was, Is Certificate }

// VariableCommand is a command of the report that sets a variable. The
// command line the window starts is given the window's own variables, and a
// window is given its own when it starts, so one set after that changes no
// report of this window - and "nothing changed" would then be read as "the
// command did not work".
type VariableCommand int

// The two commands the report sets a variable with, and none.
const (
	NoVariable VariableCommand = iota
	// ForAccount is setx: a program started afterwards has the variable.
	ForAccount
	// ForShell is export: only what that terminal starts has it.
	ForShell
)

// accountCommand and shellCommand open the two commands that set a variable.
// Copies of how internal/core/trust writes them, held equal to its own by a
// guard that reads both (internal/guard/window_test.go).
const (
	accountCommand = "setx "
	shellCommand   = "export "
)

// Compare is what differs in is from was, two reports of one request.
func Compare(was, is Report) Changes {
	c := Changes{Was: was.Verdict, Is: is.Verdict}
	before := map[string]Status{}
	for _, l := range was.Layers {
		before[l.ID] = l.Status
	}
	for _, l := range is.Layers {
		if status, there := before[l.ID]; there && status != l.Status {
			c.Layers = append(c.Layers, LayerChange{Was: status, Is: l})
		}
	}
	c.Stores, c.Variable = compareStores(was.stores(), is.stores())
	if a, b := was.leaf(), is.leaf(); a != nil && b != nil && a.Fingerprint != b.Fingerprint {
		c.Leaf = &LeafChange{Was: *a, Is: *b}
	}
	return c
}

// storeKey is what tells one store from another: the instance is what tells
// two of one runtime apart (report.TrustStore.Instance).
type storeKey struct{ runtime, instance string }

// compareStores is the stores whose answer changed, in the order of this run
// and then the ones it did not find.
//
// A RUN THAT ASKED NO STORE LISTS NONE. The server did not answer, so there
// was no certificate to ask about, and the layer's own line says that - a row
// for every program on the machine would say it once more for each.
func compareStores(was, is []Store) ([]StoreChange, VariableCommand) {
	if len(was) == 0 || len(is) == 0 {
		return nil, NoVariable
	}
	before := map[storeKey]Store{}
	for _, s := range was {
		before[storeKey{s.Runtime, s.Instance}] = s
	}
	var changes []StoreChange
	variable := NoVariable
	for _, s := range is {
		key := storeKey{s.Runtime, s.Instance}
		earlier, there := before[key]
		delete(before, key)
		if !there || earlier.Trust != s.Trust {
			changes = append(changes, StoreChange{Runtime: s.Runtime, Instance: s.Instance, Was: earlier.Trust, Is: s.Trust, New: !there})
		}
		if kind := s.variableCommand(); s.Trust != TrustYes && kind == earlier.variableCommand() && kind != NoVariable {
			variable = kind
		}
	}
	for _, s := range was {
		if _, left := before[storeKey{s.Runtime, s.Instance}]; left {
			changes = append(changes, StoreChange{Runtime: s.Runtime, Instance: s.Instance, Was: s.Trust, Gone: true})
		}
	}
	return changes, variable
}

// variableCommand is whether the store's command sets a variable, and which
// of the two does it.
func (s Store) variableCommand() VariableCommand {
	switch {
	case strings.HasPrefix(s.Command, accountCommand):
		return ForAccount
	case strings.HasPrefix(s.Command, shellCommand):
		return ForShell
	}
	return NoVariable
}

// stores is every row of the trust matrix.
func (r Report) stores() []Store {
	var all []Store
	for _, l := range r.Layers {
		all = append(all, l.Stores...)
	}
	return all
}

// leaf is the server's own certificate - the first of the chain the report
// carries on one of its handshakes (ADR45) - or nil when no server sent one.
func (r Report) leaf() *Certificate {
	for _, l := range r.Layers {
		for _, f := range l.Findings {
			if f.Handshake != nil && len(f.Handshake.Chain) > 0 {
				return &f.Handshake.Chain[0]
			}
		}
	}
	return nil
}

// ResultChanged is whether the status of the whole result is another one.
func (c Changes) ResultChanged() bool { return c.Was.Status != c.Is.Status }

// Count is how many things changed: the result, each layer, each store and
// the certificate.
func (c Changes) Count() int {
	n := len(c.Layers) + len(c.Stores)
	if c.ResultChanged() {
		n++
	}
	if c.Leaf != nil {
		n++
	}
	return n
}

// Gained is how many stores of both runs trust the server now and did not.
func (c Changes) Gained() int {
	return c.stores(func(s StoreChange) bool { return s.Is == TrustYes })
}

// Lost is how many stores of both runs trusted the server and now say no. A
// store that trusted it and was not assessed this time is not one of them:
// nothing is known of it.
func (c Changes) Lost() int {
	return c.stores(func(s StoreChange) bool { return s.Was == TrustYes && s.Is == TrustNo })
}

func (c Changes) stores(is func(StoreChange) bool) int {
	n := 0
	for _, s := range c.Stores {
		if !s.New && !s.Gone && is(s) {
			n++
		}
	}
	return n
}
