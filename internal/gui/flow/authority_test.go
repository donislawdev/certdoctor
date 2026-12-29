package flow

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/donislawdev/certdoctor/internal/child"
	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/gui/request"
	"github.com/donislawdev/certdoctor/internal/gui/words"
)

// unsavedNote is the example report with the trust layer's note that no
// certificate was saved, and why.
func unsavedNote(t *testing.T, why string) []byte {
	t.Helper()
	b := report(t)
	at := []byte(`"notes": [`)
	if bytes.Count(b, at) != 1 {
		t.Fatal("the example report has no one list of notes to add to")
	}
	return bytes.Replace(b, at, []byte(`"notes": [{"kind":"skipped","layer":"L5","field":"trust_matrix","reason":null,`+
		`"detail":"--save-ca wrote no file: `+why+`"},`), 1)
}

// reported is a flow on the example report, asked with a limit of 60 s.
func reported(t *testing.T, now time.Time) *Flow {
	t.Helper()
	f := New(version)
	run := f.Begin(request.Request{Address: "https://example.com", Typed: map[string]string{"timeout": "60"}}, now)
	if !f.Finish(run.ID, child.Process{Out: report(t), Code: 4}) || f.Phase() != Reported {
		t.Fatal("the example report did not end the run as a report")
	}
	return f
}

// TestTheCertificateIsSavedByTheSameRunAgain walks the authority's dialog the
// way a person does (ADR166 point 4): offered on the example report, a file
// in the way, the run with --save-ca and its limit, Cancel and its late
// answer, a second run, and its report in the place of the first.
func TestTheCertificateIsSavedByTheSameRunAgain(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if New(version).Authority() != nil {
		t.Error("the certificate is offered with no report")
	}
	f := reported(t, now)
	a := f.Authority()
	if a == nil || a.Step() != SaveAsking {
		t.Fatal("the example report, with a command waiting for the certificate, is not offered it")
	}
	folder := t.TempDir()
	path := filepath.Join(folder, "ca.pem")
	present := func(p string) bool { return p == path }

	if _, ok := a.Press(folder, "ca", present, now); ok || a.Step() != SaveTaken || a.Path() != path {
		t.Fatalf("a file in the way left the dialog at %d for %q", a.Step(), a.Path())
	}
	first, ok := a.Press(folder, "ca", present, now)
	want := request.Request{Address: "https://example.com", Typed: map[string]string{"timeout": "60"}}.AuthorityArgs(path)
	if !ok || a.Step() != SaveWriting || !slices.Equal(first.Args, want) || !first.Deadline.Equal(now.Add(60*time.Second+child.Grace)) {
		t.Fatalf("Replace ran %q until %v at %d, want %q", first.Args, first.Deadline, a.Step(), want)
	}
	if p := a.Progress(now.Add(12 * time.Second)); p.Text != "12 s of the 60 s limit" || !p.Bounded {
		t.Errorf("the run says %q, bounded %v", p.Text, p.Bounded)
	}

	later := now.Add(time.Minute)
	a.Cancel()
	if a.Step() != SaveAsking {
		t.Fatalf("Cancel left the dialog at %d", a.Step())
	}
	if _, ok := a.Press(folder, "ca", present, later); ok || a.Step() != SaveTaken {
		t.Fatal("after Cancel, the file in the way was replaced without being shown again")
	}
	second, ok := a.Press(folder, "ca", present, later)
	if !ok || second.ID == first.ID {
		t.Fatalf("the run after Cancel has the cancelled one's number %d", second.ID)
	}
	a.Finish(first.ID, child.Process{Out: report(t), Code: 4})
	if a.Step() != SaveWriting || f.Adopt(a) {
		t.Fatal("the answer of the cancelled run was taken for the answer of the one after it")
	}
	a.Finish(second.ID, child.Process{Out: report(t), Code: 4})
	if a.Step() != SaveDone || !f.Adopt(a) || f.Outcome().Saved != path || !f.Began().Equal(later) {
		t.Fatalf("the run that saved the file is at %d, the report says it saved %q", a.Step(), f.Outcome().Saved)
	}
	if again := f.Again(now); slices.Contains(again.Args, "--save-ca="+path) {
		t.Errorf("Run again after the certificate was saved asks for it again: %q", again.Args)
	}
}

// TestACertificateNotSavedSaysWhy - the trust layer's note, whether the run
// ended with its verdict's code or with IO after a write that failed; the
// command line's own refusal before the run; and what the trouble screen
// says of a run that did not get as far. None of them takes the place of the
// report on the screen.
func TestACertificateNotSavedSaysWhy(t *testing.T) {
	for _, c := range []struct {
		name string
		p    func(t *testing.T) child.Process
		want string
	}{
		{"no store had it", func(t *testing.T) child.Process {
			return child.Process{Out: unsavedNote(t, "no store here holds an anchor for this chain"), Code: 4}
		}, "No store here holds an anchor for this chain."},
		{"the write failed after the report", func(t *testing.T) child.Process {
			return child.Process{Out: unsavedNote(t, "moving the certificate to C:\\\\ca.pem: Access is denied."), Code: int(exitcode.IO),
				Printed: []byte("certdoctor: --save-ca wrote no file: moving the certificate to C:\\ca.pem: Access is denied.\n")}
		}, "Moving the certificate to C:\\ca.pem: Access is denied."},
		{"refused before the run", func(*testing.T) child.Process {
			return child.Process{Code: int(exitcode.Config), Printed: []byte("certdoctor: --save-ca: C:\\ca.pem is already there and is not one PEM certificate\n")}
		}, "--save-ca: C:\\ca.pem is already there and is not one PEM certificate."},
		{"refused in silence", func(*testing.T) child.Process { return child.Process{Code: int(exitcode.Config)} }, words.T(words.RefusedTitle) + "."},
		{"not started", func(*testing.T) child.Process { return child.Process{Missing: true, Program: "/opt/certdoctor"} },
			Trouble{Kind: Missing, Program: "/opt/certdoctor"}.Sentences().What},
	} {
		now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
		f := reported(t, now)
		before := f.Outcome()
		a := f.Authority()
		run, _ := a.Press(t.TempDir(), "ca", func(string) bool { return false }, now)
		a.Finish(run.ID, c.p(t))
		if a.Step() != SaveFailed || a.Said() != c.want {
			t.Errorf("%s: at %d saying %q, want %q", c.name, a.Step(), a.Said(), c.want)
		}
		if f.Adopt(a) || !bytes.Equal(f.Outcome().Document, before.Document) {
			t.Errorf("%s: a run that saved nothing took the place of the report", c.name)
		}
		a.Changed()
		if _, ok := a.Press(t.TempDir(), "ca", func(string) bool { return false }, now); !ok {
			t.Errorf("%s: a certificate not saved cannot be tried again", c.name)
		}
	}
}

// TestTheCertificatesNameIsTheHostAndWhatItHolds - no time in it: the file is
// the authority, whichever run saved it.
func TestTheCertificatesNameIsTheHostAndWhatItHolds(t *testing.T) {
	for target, want := range map[string]string{
		"https://example.com/a?token=x": "certdoctor-example.com-authority.pem",
		"https://[2001:db8::1]:8443/":   "certdoctor-2001-db8-1-authority.pem",
		"":                              "certdoctor-authority.pem",
	} {
		if got := AuthorityName(target); got != want {
			t.Errorf("%q is named %q, want %q", target, got, want)
		}
	}
}
