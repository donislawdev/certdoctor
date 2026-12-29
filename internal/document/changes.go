package document

import (
	"slices"
	"strings"
	"time"
	"unicode"
)

// Changes is what differs between two reports of one request: the one on the
// screen and the one before it. The window keeps the earlier report in memory
// and nowhere else, so there is nothing to compare with after it is closed.
//
// WHAT IS COMPARED IS WHAT THE REPORT CONCLUDED - the status of the result and
// of each layer, the answer of each trust store, which way each program goes,
// and which certificate the server sent. Its sentences are not: they carry times and counts, so two runs
// that found the same thing seldom say it in the same words, and a list of
// those would hide the one line a person ran the diagnosis again for. The one
// exception is Reason.
type Changes struct {
	// Then and Now are when the two runs began, by the window's clock.
	Then, Now time.Time
	// Was and Is are the two results. Their statuses are often the same.
	Was, Is Verdict
	Layers  []LayerChange
	Stores  []StoreChange
	// Programs are the ones that go to the server another way than before.
	Programs []ProgramChange
	// Leaf is the server's own certificate then and now, or nil when it is
	// the same one or a run did not get one.
	Leaf *LeafChange
	// Reason is whether every status and every store is the same and the
	// verdict still says something else: a server that did not answer and now
	// refuses is another problem with the same FAIL.
	Reason bool
	// Variable is the kind of command that both runs gave for a store that
	// still does not trust the server, or for a program that still goes past the
	// proxy, when it is one whose effect this window cannot see - so it may have
	// been run and have worked.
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
// window is given its own when it starts, so one set after that may change no
// report of this window - and "nothing changed" would then be read as "the
// command did not work". What a setx command set the window hands to the next
// run itself (cmd/certdoctor-gui/environment.go), so flow keeps ForAccount only
// for a run that may have been given an old value.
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
// Copies of report.SetForAccount and report.SetForShell, held equal to them by a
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
	// A RUN THAT ASKED NO STORE LISTS NONE. The server did not answer, so there
	// was no certificate to ask about, and the layer's own line says that - a row
	// for every program on the machine would say it once more for each.
	then, now := was.stores(), is.stores()
	if len(then) > 0 && len(now) > 0 {
		c.Stores, c.Variable = compareStores(asked(then, now), asked(now, then))
	}
	programs, variable := comparePrograms(was.programs(), is.programs())
	if c.Programs = programs; variable != NoVariable {
		c.Variable = variable
	}
	if a, b := was.leaf(), is.leaf(); a != nil && b != nil && a.Fingerprint != b.Fingerprint {
		c.Leaf = &LeafChange{Was: *a, Is: *b}
	}
	c.Reason = c.Count() == 0 && reasonIn(was.Verdict.Sentence) != reasonIn(is.Verdict.Sentence)
	return c
}

// reasonIn is the words of a verdict without its numbers: what it counts and
// how long it waited differ in every run, and so does the unit of the wait.
func reasonIn(sentence string) string {
	words := strings.FieldsFunc(sentence, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	return strings.Join(slices.DeleteFunc(words, func(word string) bool {
		return word == "s" || word == "ms" || strings.ContainsFunc(word, unicode.IsDigit)
	}), " ")
}

// asked is the stores of one run, and beside them the ones only the other run
// found that this one could not ask about, as not assessed. Compared as they
// stand, those would read as programs that were not on the machine, which
// nobody established.
func asked(stores, other []Store) []Store {
	all := slices.Clone(stores)
	for _, o := range other {
		if !slices.ContainsFunc(stores, o.same) && slices.ContainsFunc(stores, o.unaskedBy) {
			all = append(all, Store{Runtime: o.Runtime, Instance: o.Instance, Trust: TrustNotAssessed})
		}
	}
	return all
}

// same is whether two rows of two runs are one store.
func (s Store) same(row Store) bool { return s.Runtime == row.Runtime && s.Instance == row.Instance }

// unaskedBy is whether row, of a run that does not have s, says why it does not.
//
// A FAMILY OF PROGRAMS THAT GAVE NO ANSWER is one row named after itself, where a
// store has its path: they ran past the time limit, say. Every family the run
// could not ask has its row, pip's beside python's, so one without a row was
// asked and is not there. AND A PYTHON THAT GAVE NO ANSWER has a row of its own
// and none for its pip, which stands under the same path: python is what says
// whether it has one.
func (s Store) unaskedBy(row Store) bool {
	return row.Runtime == s.Runtime && row.Instance == row.Runtime ||
		row.Instance == s.Instance && row.Trust == TrustNotAssessed
}

// storeKey is what tells one store from another: the instance is what tells
// two of one runtime apart (report.TrustStore.Instance).
type storeKey struct{ runtime, instance string }

// compareStores is the stores whose answer changed, in the order of this run
// and then the ones it did not find.
//
// A STORE WITH NO ANSWER IN EITHER RUN DID NOT CHANGE: not assessed in one and
// not found in the other, it told a person nothing then and tells them nothing
// now. An alias that starts in one run and hangs in the next would otherwise be
// a change every time (measured 2026-12-24 on Windows Server 2025).
func compareStores(was, is []Store) ([]StoreChange, VariableCommand) {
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
		if there && earlier.Trust != s.Trust || !there && s.Trust != TrustNotAssessed {
			changes = append(changes, StoreChange{Runtime: s.Runtime, Instance: s.Instance, Was: earlier.Trust, Is: s.Trust, New: !there})
		}
		if kind := variableCommand(s.Command); s.Trust != TrustYes && kind == variableCommand(earlier.Command) && kind != NoVariable {
			variable = kind
		}
	}
	for _, s := range was {
		if _, left := before[storeKey{s.Runtime, s.Instance}]; left && s.Trust != TrustNotAssessed {
			changes = append(changes, StoreChange{Runtime: s.Runtime, Instance: s.Instance, Was: s.Trust, Gone: true})
		}
	}
	return changes, variable
}

// variableCommand is whether a command of the report sets a variable, and which
// of the two does it.
func variableCommand(command string) VariableCommand {
	switch {
	case strings.HasPrefix(command, accountCommand):
		return ForAccount
	case strings.HasPrefix(command, shellCommand):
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

// Count is how many things changed: the result, each layer, each store, each
// program, the certificate, and the reason when it is all that did.
func (c Changes) Count() int {
	n := len(c.Layers) + len(c.Stores) + len(c.Programs)
	if c.ResultChanged() {
		n++
	}
	if c.Leaf != nil {
		n++
	}
	if c.Reason {
		n++
	}
	return n
}

// Gained is how many stores of both runs said no and trust the server now. One
// that was not assessed the first time may have trusted it all along.
func (c Changes) Gained() int {
	return c.stores(func(s StoreChange) bool { return s.Was == TrustNo && s.Is == TrustYes })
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
