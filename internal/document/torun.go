package document

import "slices"

// ToRun is every command a layer's stores give a person, gathered for the
// card that copies them together: once each, in the order the report lists
// the stores, and in two lists by the rights they need - the two go into two
// terminals, an ordinary one and one opened as administrator, and no comment
// syntax is shared by the Command Prompt, PowerShell and a POSIX shell to
// label them apart in one paste.
//
// ONCE EACH, because two stores can be handed the same line: on Windows the
// platform's store for this account and python both get the same certutil
// line, and on Linux python appending to the distribution's bundle gets the
// platform store's append, spelled the same (internal/core/trust/fix.go). An
// append run twice puts the certificate into the file twice.
//
// A LINE ANY STORE SAYS NEEDS ADMINISTRATOR RIGHTS GOES WITH THOSE. The same
// line changes the same thing, so the stores agree on it - and were they ever
// not to, the stricter answer is the one that does not fail for want of
// rights.
type ToRun struct {
	Yours, Admin ToRunList
	// Placeholders are what a person still has to fill in, once each, in the
	// order the lines first name them - none when every line is ready to paste.
	Placeholders []string
}

// ToRunList is one of the two lists: its lines, and the notes the stores
// give on them, once each.
//
// THE NOTES TRAVEL WITH THE LINES. Copied together, the lines skip the rows
// a person would otherwise open one by one, and what those rows say beside a
// command is what changes how it is run - a line for the Command Prompt that
// PowerShell does not run, a dialog Windows opens, a file a package manager
// writes again.
type ToRunList struct {
	Lines, Notes []string
}

// ToRun gathers the commands of the layer's stores.
func (l Layer) ToRun() ToRun {
	var order []string
	admin := map[string]bool{}
	notes := map[string][]string{}
	var run ToRun
	for _, s := range l.Stores {
		if s.Command == "" {
			continue
		}
		if _, seen := admin[s.Command]; !seen {
			order = append(order, s.Command)
		}
		admin[s.Command] = admin[s.Command] || s.NeedsAdmin
		if s.Caveat != "" {
			notes[s.Command] = append(notes[s.Command], s.Caveat)
		}
		for _, p := range s.Placeholders {
			if !slices.Contains(run.Placeholders, p) {
				run.Placeholders = append(run.Placeholders, p)
			}
		}
	}
	for _, command := range order {
		list := &run.Yours
		if admin[command] {
			list = &run.Admin
		}
		list.Lines = append(list.Lines, command)
		for _, note := range notes[command] {
			if !slices.Contains(list.Notes, note) {
				list.Notes = append(list.Notes, note)
			}
		}
	}
	return run
}

// Count is how many lines there are to run.
func (r ToRun) Count() int { return len(r.Yours.Lines) + len(r.Admin.Lines) }
