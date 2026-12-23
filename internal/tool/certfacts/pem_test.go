package certfacts

import (
	"bytes"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"
)

// goodPEM is one block nothing is wrong with.
const goodPEM = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"

// blocksOf is every block next finds in text.
func blocksOf(next func([]byte) (*pem.Block, []byte), text []byte) []*pem.Block {
	var found []*pem.Block
	for {
		var block *pem.Block
		if block, text = next(text); block == nil {
			return found
		}
		found = append(found, block)
	}
}

// losesGo are the entries pem.Decode gives up on a whole file at.
var losesGo = map[string]string{
	"the one fuzzing found":          "-----BEGIN -----\n-----END :\n",
	"an empty block, a note at END":  "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----: the old root\n",
	"only headers, and a note there": "-----BEGIN CERTIFICATE-----\nName: x\n-----END CERTIFICATE-----: the old root\n",
}

func TestADamagedEntryHidesNothingBelowIt(t *testing.T) {
	for name, above := range losesGo {
		text := []byte(above + goodPEM + goodPEM)
		if read := blocksOf(NextPEM, text); len(read) != 2 {
			t.Errorf("%s: %d of the 2 blocks below it were read", name, len(read))
		}
		// THE CANARY, and the reason the reader is there. The day a Go release
		// reads past this entry, this fails, and NextPEM can go.
		if read := blocksOf(pem.Decode, text); len(read) != 0 {
			t.Errorf("%s: pem.Decode reads %d of the blocks below it now, so it no longer needs a reader of ours", name, len(read))
		}
	}
}

func TestWhatPEMDecodeReadsIsReadTheSame(t *testing.T) {
	for name, c := range map[string]struct {
		text  string
		types []string
	}{
		"nothing":                  {"", nil},
		"no block":                 {"# my roots\n", nil},
		"one":                      {goodPEM, []string{"CERTIFICATE"}},
		"no line break at the end": {strings.TrimSpace(goodPEM), []string{"CERTIFICATE"}},
		"Windows line breaks":      {strings.ReplaceAll(goodPEM, "\n", "\r\n") + goodPEM, []string{"CERTIFICATE", "CERTIFICATE"}},
		"two kinds":                {strings.ReplaceAll(goodPEM, "CERTIFICATE", "KEY") + goodPEM, []string{"KEY", "CERTIFICATE"}},
		"a cut one above":          {"-----BEGIN CERTIFICATE-----\nMAA\n" + goodPEM, []string{"CERTIFICATE"}},
		"broken base64 above":      {strings.ReplaceAll(goodPEM, "MAA=", "M*A") + goodPEM, []string{"CERTIFICATE"}},
		"a note after END above":   {strings.TrimSpace(goodPEM) + " old\n" + goodPEM, []string{"CERTIFICATE"}},
		"two on one line":          {strings.TrimSpace(goodPEM) + goodPEM, nil},
		"an END and no BEGIN":      {"text\n-----END CERTIFICATE-----\n" + goodPEM, []string{"CERTIFICATE"}},
	} {
		var types []string
		for _, block := range blocksOf(NextPEM, []byte(c.text)) {
			types = append(types, block.Type)
		}
		if !slices.Equal(types, c.types) {
			t.Errorf("%s: read %q, want %q", name, types, c.types)
		}
		if missed := missedOfGo([]byte(c.text)); missed != "" {
			t.Errorf("%s: %s", name, missed)
		}
	}
}

// TestNoBlockLeftHandsBackWhatItWasGiven is what a caller reads the text below
// the last block from.
func TestNoBlockLeftHandsBackWhatItWasGiven(t *testing.T) {
	text := []byte("a note\n-----END X-----\nanother")
	if block, rest := NextPEM(text); block != nil || !bytes.Equal(rest, text) {
		t.Errorf("NextPEM gave %v and %q", block, rest)
	}
}

// TestALongRunOfDamagedEntriesIsReadOnce - a reader that began again from the
// top after each of them would look at these two megabytes tens of thousands of
// times, which is minutes and not moments.
func TestALongRunOfDamagedEntriesIsReadOnce(t *testing.T) {
	text := append(bytes.Repeat([]byte("-----BEGIN -----\n-----END :\n"), 2<<20/28), goodPEM...)
	began := time.Now()
	if read := blocksOf(NextPEM, text); len(read) != 1 {
		t.Fatalf("%d blocks were read below the damaged ones, want 1", len(read))
	}
	if took := time.Since(began); took > 20*time.Second {
		t.Errorf("reading %d bytes took %v", len(text), took)
	}
}

// missedOfGo is what is wrong when a block pem.Decode reads is not read here,
// in the same place and with the same bytes, and nothing when all are.
func missedOfGo(text []byte) string {
	ours := blocksOf(NextPEM, text)
	for i, want := range blocksOf(pem.Decode, text) {
		if i >= len(ours) || ours[i].Type != want.Type || !bytes.Equal(ours[i].Bytes, want.Bytes) || len(ours[i].Headers) != len(want.Headers) {
			return "pem.Decode reads a block that is not read here, or not the same"
		}
	}
	return ""
}

// FuzzNothingAboveAPEMBlockHidesIt puts anything at all above a good block and
// asks for two things: the good block is found, and every block Go's own
// reader finds is found the same.
func FuzzNothingAboveAPEMBlockHidesIt(f *testing.F) {
	for _, above := range losesGo {
		f.Add([]byte(above))
	}
	for _, seed := range []string{
		"", goodPEM, "-----BEGIN X-----\nA: b\n\n", "-----END -----BEGIN X-----\n", "\r\n-----END X",
		strings.TrimSpace(goodPEM) + goodPEM, "-----BEGIN X-----\nProc-Type: 4,ENCRYPTED\n\nMAA=\n-----END X-----",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, above []byte) {
		text := slices.Concat(above, []byte("\n"), []byte(goodPEM))
		read := blocksOf(NextPEM, text)
		if len(read) == 0 || read[len(read)-1].Type != "CERTIFICATE" || !bytes.Equal(read[len(read)-1].Bytes, []byte{0x30, 0}) {
			t.Fatalf("the block below this is not read:\n%q", above)
		}
		if missed := missedOfGo(text); missed != "" {
			t.Fatalf("%s:\n%q", missed, above)
		}
	})
}
