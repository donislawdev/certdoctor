package words

import "testing"

// TestWhatAProgramSaidIsASentence - a word gets its capital, a path and a
// drive letter stay as they are, and there is one full stop.
func TestWhatAProgramSaidIsASentence(t *testing.T) {
	for said, want := range map[string]string{
		"the file is there": "The file is there.", "Access is denied.": "Access is denied.", " no space left... ": "No space left.",
		"c:/reports is gone": "c:/reports is gone.", "/srv/reports is gone": "/srv/reports is gone.", "": ".", "a": "a.",
	} {
		if got := Sentence(said); got != want {
			t.Errorf("%q becomes %q, want %q", said, got, want)
		}
	}
}
