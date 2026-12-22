package main

import (
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/core/exitcode"
	"github.com/donislawdev/certdoctor/internal/core/switches"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// panicked is how guarded begins the sentence about a panic. The code beside it
// is a declared one, so a fuzz test that asked only about the code would call a
// panic an answer.
const panicked = "certdoctor: internal failure"

// fuzzedPath is the file the fuzz test below puts its bytes in.
const fuzzedPath = "given.file"

// fileQuestions is every command line that reads a file a person names: a saved
// report in every format, and every input of every tool, alone and inside a
// request document. A tool with two inputs gets a good file for the other one.
func fileQuestions() [][]string {
	var questions [][]string
	for _, format := range switches.Formats {
		questions = append(questions, []string{"--from", fuzzedPath, "--format", format})
	}
	for _, tool := range spec.All {
		for i := range tool.Inputs {
			args := []string{"tool", tool.ID}
			for j := range tool.Inputs {
				path := "other.file"
				if i == j {
					path = fuzzedPath
				}
				args = append(args, "--"+tool.FileSwitch(j), path)
			}
			questions = append(questions, args, append(slices.Clone(args), "--json"))
		}
		questions = append(questions, []string{"tool", tool.ID, "--request", fuzzedPath, "--json"})
	}
	return questions
}

// askedOf runs one of those command lines with content in the file.
func askedOf(args []string, content string) *harness {
	return toolRun(nil, nil, map[string]string{fuzzedPath: content, "other.file": "example.com"}, args...)
}

// wholeFiles is a good file for every one of those questions.
func wholeFiles(t testing.TB) []string {
	t.Helper()
	der, csr := testCertificate(t), testRequest(t)
	inputs := map[string][]byte{"certificates": der, "csr": csr, "token": []byte(testToken),
		"list": []byte("example.com,.corp.test"), "address": []byte("example.com")}
	files := []string{invoke("https://example.com", "--json").stdout.String(),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	for _, tool := range spec.All {
		given := map[string]any{}
		for _, in := range tool.Inputs {
			files = append(files, string(inputs[in.Name]))
			given[in.Name] = map[string]any{"base64": inputs[in.Name]}
		}
		document, err := json.Marshal(map[string]any{"schema_version": spec.SchemaVersion, "tool": tool.ID, "inputs": given})
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, string(document))
	}
	return files
}

// FuzzAnyFileEndsInAnAnswerOrARefusal gives the program a file of any bytes at
// all, whichever way a person can name one, and holds what they see: an answer
// that is text and, asked for JSON, a document - or a sentence saying why not,
// with nothing on standard output. A damaged file is never a panic, and never a
// code that says something about a server.
func FuzzAnyFileEndsInAnAnswerOrARefusal(f *testing.F) {
	questions, whole := fileQuestions(), wholeFiles(f)
	for which, args := range questions {
		// A question every good file is refused at would hold nothing below.
		if !slices.ContainsFunc(whole, func(content string) bool { return askedOf(args, content).code == exitcode.OK }) {
			f.Fatalf("%q answers none of the good files", args)
		}
		for _, seed := range []string{"", "\x00", "\xff\xfe{\x00", "\xef\xbb\xbf" + testToken, "a\nb\nc\n", "{", "null"} {
			f.Add(uint8(which), seed)
		}
		for _, seed := range whole {
			half := len(seed) / 2
			f.Add(uint8(which), seed)
			f.Add(uint8(which), seed[:half])
			f.Add(uint8(which), seed[:half]+"\x9b"+seed[half:])
		}
	}

	f.Fuzz(func(t *testing.T, which uint8, content string) {
		args := questions[int(which)%len(questions)]
		h := askedOf(args, content)
		said, out := h.stderr.String(), h.stdout.String()
		if strings.Contains(said, panicked) {
			t.Fatalf("%q panicked on %q: %s", args, content, said)
		}
		switch h.code {
		case exitcode.OK:
			holdsAnAnswer(t, args, content, out)
		case exitcode.Config:
			if !strings.HasPrefix(said, "certdoctor: ") || out != "" {
				t.Fatalf("%q refused %q with %q on standard error and %q on standard output", args, content, said, out)
			}
		default:
			t.Fatalf("%q ended with %s on %q: %s", args, h.code.Name(), content, said)
		}
	})
}

// holdsAnAnswer refuses an answer that is empty, that is not text, that could
// steer a terminal, or that was asked for as JSON and is not.
func holdsAnAnswer(t *testing.T, args []string, content, out string) {
	t.Helper()
	if out == "" || !utf8.ValidString(out) {
		t.Fatalf("%q answered %q with something that is not text: %q", args, content, out)
	}
	if i := strings.IndexFunc(out, func(r rune) bool { return r < ' ' && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 }); i >= 0 {
		t.Fatalf("%q answered %q with a control character at byte %d: %q", args, content, i, out[max(0, i-40):min(len(out), i+40)])
	}
	if asked := args[len(args)-1]; (asked == "--json" || asked == "json") && !json.Valid([]byte(out)) {
		t.Fatalf("%q answered %q with a document that is not JSON", args, content)
	}
}
