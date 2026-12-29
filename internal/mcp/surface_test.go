package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/quick"
	"unicode"

	"github.com/donislawdev/certdoctor/internal/core/layer"
	"github.com/donislawdev/certdoctor/internal/core/switches"
	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// contract is every tool with the fields it takes, a star after a field that
// has to be given. The names are public: prompts and saved conversations are
// written around them, so a change here is a change for somebody.
var contract = map[string]string{
	"get_status":         "",
	"diagnose":           "address* timeout_seconds pac_url with_variables",
	"diagnose_many":      "addresses* timeout_seconds pac_url with_variables",
	"check_again":        "report* with_variables",
	"read_report":        "report* part layer program trust from",
	"compare_reports":    "earlier* later*",
	"list_reports":       "",
	"write_ticket":       "report*",
	"open_report":        "file*",
	"save_report":        "report* file* format",
	"save_certificate":   "report* file*",
	"decode_certificate": "text file",
	"decode_csr":         "text file",
	"decode_jwt":         "text file",
	"check_no_proxy":     "list address*",
	"explain":            "topic",
	"job_status":         "job",
	"stop_job":           "job*",
}

// adds are the tools that make a file, and outside the ones that connect: what
// an app asks its person about before it lets a model call them.
var (
	adds    = []string{"save_certificate", "save_report"}
	outside = []string{"check_again", "diagnose", "diagnose_many", "save_certificate"}
)

// TestTheToolsKeepTheirNamesAndWhatTheyTake.
func TestTheToolsKeepTheirNamesAndWhatTheyTake(t *testing.T) {
	got := map[string]string{}
	var add, open []string
	for _, tool := range tools() {
		s := tool.Input.(schema)
		required, _ := s["required"].([]string)
		properties := s["properties"].(schema)
		var fields []string
		for _, name := range strings.Fields(contract[tool.Name]) {
			name = strings.TrimSuffix(name, "*")
			if properties[name] == nil {
				continue
			}
			if slices.Contains(required, name) {
				name += "*"
			}
			fields = append(fields, name)
		}
		if len(fields) != len(properties) {
			t.Errorf("%s takes %d fields and the contract names %d of them", tool.Name, len(properties), len(fields))
		}
		got[tool.Name] = strings.Join(fields, " ")
		if !tool.Hints.ReadOnly {
			add = append(add, tool.Name)
		}
		if tool.Hints.OpenWorld {
			open = append(open, tool.Name)
		}
		if tool.Hints.Destructive || s["additionalProperties"] != false {
			t.Errorf("%s says it removes something or takes any field", tool.Name)
		}
		for name, p := range properties {
			if says, _ := p.(schema)["description"].(string); !strings.HasSuffix(says, ".") {
				t.Errorf("%s: the field %s is described as %q", tool.Name, name, says)
			}
		}
		if !strings.HasSuffix(tool.Description, ".") || tool.Title == "" {
			t.Errorf("%s is described as %q", tool.Name, tool.Description)
		}
	}
	if !maps.Equal(got, contract) {
		t.Errorf("the tools are\n%v\nand the contract is\n%v", got, contract)
	}
	slices.Sort(add)
	slices.Sort(open)
	if !slices.Equal(add, adds) || !slices.Equal(open, outside) {
		t.Errorf("%v add files and %v connect, want %v and %v", add, open, adds, outside)
	}
}

// TestWhatTheProgramCanDoAnAssistantCanDoToo goes through every switch of a
// diagnosis and every decoder: each has a tool here, or a reason not to. So a
// new one is decided about instead of forgotten.
func TestWhatTheProgramCanDoAnAssistantCanDoToo(t *testing.T) {
	covered := map[string]string{
		"timeout": "diagnose timeout_seconds", "pac-url": "diagnose pac_url", "save-ca": "save_certificate file", "from": "open_report file",
		"json": "read_report part", "format": "save_report format", "out": "save_report file",
		"tool cert": "decode_certificate text", "tool csr": "decode_csr text", "tool jwt": "decode_jwt text", "tool noproxy": "check_no_proxy list",
	}
	const unbuilt = "it is not built yet, and the command line refuses it too"
	left := map[string]string{
		"redact":        "the person decides it for all of them, with mcp allow diagnose --redact",
		"probe-timeout": "a detail of a slow computer, which timeout_seconds raises as well",
		"in":            unbuilt, "image": unbuilt, "compare": unbuilt,
		"quiet": "about a terminal", "verbose": "about a terminal", "no-color": "about a terminal",
		"help": "explain and the descriptions of the tools", "version": "get_status says it", "license": "a text for the person",
	}
	var all []string
	for _, s := range switches.All {
		all = append(all, s.Name)
	}
	for _, tool := range spec.All {
		all = append(all, "tool "+tool.ID)
	}
	for _, name := range all {
		where, offered := covered[name]
		if (left[name] != "") == offered {
			t.Errorf("%s has to have either a tool or a reason", name)
		}
		if tool, field, _ := strings.Cut(where, " "); offered && !slices.Contains(strings.Fields(strings.ReplaceAll(contract[tool], "*", "")), field) {
			t.Errorf("%s is said to be the field %s of %s, which has none", name, field, tool)
		}
	}
	if len(covered)+len(left) != len(all) {
		t.Errorf("this test names %d things and the program has %d", len(covered)+len(left), len(all))
	}
}

// TestEveryTopicIsExplained, and the schema names exactly the ones there are.
func TestEveryTopicIsExplained(t *testing.T) {
	s := serve(t, everything)
	offered := schemaOf(reflect.TypeFor[explainInput]())["properties"].(schema)["topic"].(schema)["enum"].([]string)
	var names []string
	for _, topic := range topics() {
		names = append(names, topic.name)
		got := s.must("explain", object{"topic": topic.name})
		if got["topic"] != topic.name || len(got["terms"].([]any)) == 0 {
			t.Errorf("%s is explained as %v", topic.name, got)
		}
	}
	if !slices.Equal(names, offered) {
		t.Errorf("the topics are %v and the schema offers %v", names, offered)
	}
	if first := s.must("explain", nil); first["topic"] != "layers" || len(first["terms"].([]any)) != len(layer.All) {
		t.Errorf("without a topic it explains %v", first)
	}
	for _, term := range s.must("explain", object{"topic": "statuses"})["terms"].([]any) {
		if term.(object)["means"] == nil {
			t.Errorf("%v has no meaning", term)
		}
	}
	read := schemaOf(reflect.TypeFor[readInput]())["properties"].(schema)["layer"].(schema)["enum"].([]string)
	var layers []string
	for _, id := range layer.All {
		layers = append(layers, string(id))
	}
	if !slices.Equal(read, layers) {
		t.Errorf("read_report offers the layers %v and there are %v", read, layers)
	}
}

// TestTheTextsNameToolsThatExist: a tool named in a text for a model is one it
// will try to call.
func TestTheTextsNameToolsThatExist(t *testing.T) {
	texts := []string{instructions, turnedOff, mayNotDiagnose, noFolder}
	for _, tool := range tools() {
		texts = append(texts, tool.Description)
		for _, p := range tool.Input.(schema)["properties"].(schema) {
			texts = append(texts, p.(schema)["description"].(string))
		}
	}
	known := []string{"with_variables", "timeout_seconds", "pac_url", "next_from", "certdoctor", "exit_codes"}
	for name := range contract {
		known = append(known, name)
	}
	unknown := func(text string) []string {
		words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && r != '_' })
		return slices.DeleteFunc(words, func(w string) bool {
			return !strings.Contains(w, "_") || w != strings.ToLower(w) || slices.Contains(known, w)
		})
	}
	for _, text := range texts {
		if missing := unknown(text); len(missing) > 0 {
			t.Errorf("%q names %v", text, missing)
		}
	}
	// The canary: a tool that is not there is seen.
	if missing := unknown("Call read_reports first."); len(missing) != 1 {
		t.Error("a tool that does not exist was not noticed")
	}
}

// TestAMistakeInACallIsNamed is what a model reads to put its next call right.
func TestAMistakeInACallIsNamed(t *testing.T) {
	type taken struct {
		Name  string            `json:"name" need:"" says:"The name."`
		Kind  string            `json:"kind" one:"a,b" says:"The kind."`
		Count int               `json:"count" most:"10" says:"The count."`
		List  []string          `json:"list" says:"The list."`
		Set   map[string]string `json:"set" says:"The set."`
	}
	for given, says := range map[string]string{
		`[]`:                                  "must be one object",
		`{"name":"x"`:                         "must be one object",
		`{}`:                                  `"name" is missing: The name.`,
		`{"name":null}`:                       `"name" is missing`,
		`{"name":"  "}`:                       `"name" is empty`,
		`{"name":[]}`:                         `"name" must be text`,
		`{"name":"x","other":1}`:              `no field "other". It takes: name, kind, count, list, set`,
		`{"name":"x","kind":"c"}`:             `"kind" takes one of: a, b`,
		`{"name":"x","count":11}`:             `"count" is 11 and takes a number from 0 to 10`,
		`{"name":"x","count":-1}`:             `"count" is -1`,
		`{"name":"x","count":1.5}`:            `"count" must be a whole number`,
		`{"name":"x","count":"many"}`:         `"count" must be a whole number`,
		`{"name":"x","list":"a"}`:             `"list" must be a list`,
		`{"name":"x","list":["a",{}]}`:        `"list[1]" must be text`,
		`{"name":"x","set":[]}`:               `"set" must be an object`,
		`{"name":"x","set":{"a":["secret"]}}`: `"set" holds a value for "a" that is not text`,
	} {
		var in taken
		if err := read(jsontext.Value(given), &in); err == nil || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v, want %q", given, err, says)
		}
	}
	var in taken
	if err := read(jsontext.Value(`{"name":7,"kind":"","count":"3.0","list":[1,true,"c"],"set":{"a":1,"b":""}}`), &in); err != nil {
		t.Fatal(err)
	}
	if want := (taken{"7", "", 3, []string{"1", "true", "c"}, map[string]string{"a": "1", "b": ""}}); !reflect.DeepEqual(in, want) {
		t.Errorf("a call written loosely was read as %+v", in)
	}
	var strange struct {
		At float64 `json:"at"`
	}
	if err := read(jsontext.Value(`{"at":1}`), &strange); err == nil {
		t.Error("a field of a kind this server cannot read was passed over in silence")
	}
}

// TestWhatTheSchemaPromisesIsTaken builds calls out of every tool's own schema,
// at random, and reads them: none may be refused for its shape.
func TestWhatTheSchemaPromisesIsTaken(t *testing.T) {
	inputs := []any{&diagnoseInput{}, &manyInput{}, &againInput{}, &readInput{}, &compareInput{}, &saveInput{}, &openInput{}, &certificateInput{},
		&ticketInput{}, &certInput{}, &csrInput{}, &jwtInput{}, &noProxyInput{}, &explainInput{}, &jobInput{}, &stopInput{}, &noInput{}}
	for _, into := range inputs {
		typ := reflect.TypeOf(into).Elem()
		s := schemaOf(typ)
		required, _ := s["required"].([]string)
		err := quick.Check(func(text string, number uint16, skip uint32) bool {
			given, at := object{}, 0
			for name, p := range s["properties"].(schema) {
				if at++; skip&(1<<(at%32)) != 0 && !slices.Contains(required, name) {
					continue
				}
				switch p := p.(schema); p["type"] {
				case "integer":
					given[name] = int(number) % (p["maximum"].(int) + 1)
				case "array":
					given[name] = []string{text, "x"}
				case "object":
					given[name] = map[string]string{text: text}
				default:
					given[name] = "x" + text
					if one, ok := p["enum"].([]string); ok {
						given[name] = one[int(number)%len(one)]
					}
				}
			}
			raw, err := json.Marshal(given, jsontext.AllowInvalidUTF8(true))
			if err != nil {
				return false
			}
			err = read(raw, reflect.New(typ).Interface())
			if err != nil {
				t.Logf("%s: %v", raw, err)
			}
			return err == nil
		}, nil)
		if err != nil {
			t.Errorf("%v: %v", typ, err)
		}
	}
}

// FuzzArguments sends anything at all where the arguments of a call go. Every
// one is read or refused with a sentence, and a refusal never repeats a value.
func FuzzArguments(f *testing.F) {
	for _, seed := range []string{`{}`, `{"address":"https://example.com"}`, `{"address":1,"with_variables":{"NO_PROXY":"x"}}`, `[1]`, `{"timeout_seconds":9999999999999999999}`, "{\"address\":\"\xff\"}"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, into := range []any{&diagnoseInput{}, &manyInput{}, &readInput{}, &saveInput{}} {
			if err := read(raw, into); err != nil && !strings.HasSuffix(sentence(err), ".") {
				t.Errorf("refused with %q", sentence(err))
			}
		}
		var in diagnoseInput
		if json.Unmarshal([]byte(fmt.Sprintf(`{"address":{"x":%q}}`, "hunter2")), new(any)) == nil {
			if err := read([]byte(`{"address":{"x":"hunter2"}}`), &in); err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("a value was repeated: %v", err)
			}
		}
	})
}

// TestARefusalIsASentence.
func TestARefusalIsASentence(t *testing.T) {
	for text, want := range map[string]string{
		"the file is gone":         "The file is gone.",
		"is it there?":             "Is it there?",
		"Done.":                    "Done.",
		`"address" is missing`:     `"address" is missing.`,
		"with_variables cannot":    "with_variables cannot.",
		"addresses[1]: bad":        "addresses[1]: bad.",
		"/home/bob/x is not there": "/home/bob/x is not there.",
		" spaces ":                 "Spaces.",
	} {
		if got := sentence(errors.New(text)); got != want {
			t.Errorf("%q became %q, want %q", text, got, want)
		}
	}
}

// TestAPromptSaysWhatThePersonFilledIn, and leaves out the lines about what they
// did not.
func TestAPromptSaysWhatThePersonFilledIn(t *testing.T) {
	for _, p := range prompts() {
		full, needed := map[string]string{}, map[string]string{}
		for _, a := range p.Arguments {
			full[a.Name] = "filled{" + a.Name + "}"
			if a.Required {
				needed[a.Name] = full[a.Name]
			}
		}
		whole, err := say(p.Name, full)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range full {
			if !strings.Contains(whole, value) {
				t.Errorf("%s does not say %q: %s", p.Name, value, whole)
			}
		}
		fewer, err := say(p.Name, needed)
		if err != nil || strings.Count(fewer, "\n") != strings.Count(whole, "\n")-(len(full)-len(needed)) {
			t.Errorf("%s with only what it needs is %q, %v", p.Name, fewer, err)
		}
		if len(needed) > 0 {
			if _, err := say(p.Name, nil); err == nil || !strings.Contains(err.Error(), "needs") {
				t.Errorf("%s without what it needs: %v", p.Name, err)
			}
		}
		if _, err := say(p.Name, map[string]string{"other": "x"}); err == nil {
			t.Errorf("%s took a blank it does not have", p.Name)
		}
	}
	if _, err := say("why_does_it_not_connect", map[string]string{"address": strings.Repeat("a", longestBlank+1)}); err == nil {
		t.Error("a blank of any length was taken")
	}
	if got, err := say("through_the_proxy", map[string]string{"address": " https://a\nb "}); err != nil || !strings.Contains(got, "to https://a b, and") {
		t.Errorf("a line break in a blank came through as %q, %v", got, err)
	}
}
