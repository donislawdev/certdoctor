package systemstore

import (
	"strings"
	"testing"
)

// FuzzMicrosoftsListIsReadWholeOrNotAtAll reads the list of authorities Windows
// keeps in the registry - DER inside PKCS #7.
//
// What it holds: a list that was read names somebody. An empty one would make
// every authority look absent from Microsoft's program, and that is a FAIL made
// out of nothing.
func FuzzMicrosoftsListIsReadWholeOrNotAtAll(f *testing.F) {
	entry := listEntry{identifier: make([]byte, 20), properties: map[string][]byte{subjectNameMD5Property: make([]byte, 16)}}
	f.Add(encodeList(f, []listEntry{entry}, listOptions{}))
	f.Add(encodeList(f, []listEntry{entry, {identifier: []byte{1}}}, listOptions{optional: true}))
	f.Add(encodeList(f, nil, listOptions{}))
	f.Add([]byte{0x30, 0x80, 0, 0})
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, der []byte) {
		list, err := parseProgramList(der, testClock)
		if err == nil && len(list.subjects) == 0 {
			t.Fatalf("%x was read as a list naming no authority", der)
		}
	})
}

// FuzzADistributionsAnswerIsTakenApartWhole reads what the script inside a WSL
// distribution wrote back, and the bytes Windows keeps about its name.
//
// What it holds: a file handed over is one that was in the answer, and an answer
// that is refused hands over nothing - a store read in part would be reported as
// one missing certificates.
func FuzzADistributionsAnswerIsTakenApartWhole(f *testing.F) {
	for _, seed := range []string{
		"= 3 /etc/a\nabc\nk /etc/pki\n", "! /etc/b\nd /etc/c\n", "= 9 /etc/a\nabc\n", "= -1 /a\n\n", "= 0 /a\n\n",
		"= 99999999999999999999 /a\n", "x y\n", "k", "\n", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, answer string) {
		found, err := takeApart(answer)
		if err != nil && (len(found.files) > 0 || len(found.unreadable) > 0 || found.folder != "") {
			t.Fatalf("%q was refused and still handed over %+v", answer, found)
		}
		for path, content := range found.files {
			if path == "" || !strings.Contains(answer, path+"\n"+content+"\n") {
				t.Fatalf("%q handed over %q as %q", answer, content, path)
			}
		}
		_ = textOf([]byte(answer))
	})
}
