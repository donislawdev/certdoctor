package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/mcp/protocol"
)

// What a tool takes is one Go struct. The schema an assistant reads and the
// check of what it sent are both made from the struct, so neither can promise
// what the other refuses. The tags are:
//
//	json   the name of the field
//	says   what it is, for the model
//	need   present when the field has to be given
//	one    the values it takes, separated by commas
//	most   the largest whole number it takes

type schema = map[string]any

// schemaOf is the JSON schema of a struct a tool takes.
func schemaOf(t reflect.Type) schema {
	properties, required := schema{}, []string{}
	for _, f := range fieldsOf(t) {
		s := schemaOfValue(f.typ)
		s["description"] = f.says
		if len(f.one) > 0 {
			s["enum"] = f.one
		}
		if f.most > 0 {
			s["minimum"], s["maximum"] = 0, f.most
		}
		properties[f.name] = s
		if f.need {
			required = append(required, f.name)
		}
	}
	out := schema{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

// schemaOfValue is the schema of one value. A kind that is not here is text, and
// fill refuses a field of one, so the two cannot disagree in silence.
func schemaOfValue(t reflect.Type) schema {
	if t.Kind() == reflect.Slice {
		return schema{"type": "array", "items": schemaOfValue(t.Elem())}
	}
	if t.Kind() == reflect.Map {
		return schema{"type": "object", "additionalProperties": schemaOfValue(t.Elem())}
	}
	if t.Kind() == reflect.Int {
		return schema{"type": "integer"}
	}
	return schema{"type": "string"}
}

// field is one field of an input, read from its tags.
type field struct {
	name, says string
	need       bool
	one        []string
	most       int
	typ        reflect.Type
	index      []int
}

// fieldsOf is every field of an input, those of the structs built into it
// included.
func fieldsOf(t reflect.Type) []field {
	var out []field
	for _, f := range reflect.VisibleFields(t) {
		if f.Anonymous {
			continue
		}
		_, need := f.Tag.Lookup("need")
		most, _ := strconv.Atoi(f.Tag.Get("most"))
		var one []string
		if list := f.Tag.Get("one"); list != "" {
			one = strings.Split(list, ",")
		}
		out = append(out, field{name: f.Tag.Get("json"), says: f.Tag.Get("says"), need: need, one: one, most: most, typ: f.Type, index: f.Index})
	}
	return out
}

// read checks what an assistant sent against the struct a tool takes and fills
// it in. The error is a sentence the model can put its next call right with. It
// names a field and never repeats a value, which may be a token.
func read(raw jsontext.Value, into any) error {
	var given map[string]jsontext.Value
	if raw.Kind() != '{' || json.Unmarshal(raw, &given) != nil {
		return errors.New("the arguments of a call must be one object")
	}
	to := reflect.ValueOf(into).Elem()
	fields := fieldsOf(to.Type())
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.name
	}
	for _, name := range slices.Sorted(maps.Keys(given)) {
		if !slices.Contains(names, name) {
			return fmt.Errorf("the call has no field %q. It takes: %s", protocol.Clean(name, 60), orNone(names))
		}
	}
	for _, f := range fields {
		if err := fillField(to.FieldByIndex(f.index), f, given[f.name]); err != nil {
			return err
		}
	}
	return nil
}

// fillField fills in one field. A value of null is the same as none.
func fillField(to reflect.Value, f field, value jsontext.Value) error {
	if value == nil || value.Kind() == 'n' {
		if f.need {
			return fmt.Errorf("%q is missing: %s", f.name, f.says)
		}
		return nil
	}
	if err := fill(to, value, f.name); err != nil {
		return err
	}
	if f.need && to.Kind() == reflect.String && strings.TrimSpace(to.String()) == "" {
		return fmt.Errorf("%q is empty: %s", f.name, f.says)
	}
	if len(f.one) > 0 && to.String() != "" && !slices.Contains(f.one, to.String()) {
		return fmt.Errorf("%q takes one of: %s", f.name, strings.Join(f.one, ", "))
	}
	if to.Kind() == reflect.Int && (to.Int() < 0 || to.Int() > int64(f.most)) {
		return fmt.Errorf("%q is %d and takes a number from 0 to %d", f.name, to.Int(), f.most)
	}
	return nil
}

// fill reads one value into a field.
func fill(to reflect.Value, raw jsontext.Value, at string) error {
	switch into := to.Addr().Interface().(type) {
	case *string:
		text, ok := looseText(raw)
		if !ok {
			return fmt.Errorf("%q must be text", at)
		}
		*into = text
	case *int:
		text, _ := looseText(raw)
		n, err := strconv.Atoi(strings.TrimSuffix(text, ".0"))
		if err != nil {
			return fmt.Errorf("%q must be a whole number", at)
		}
		*into = n
	case *[]string:
		var items []jsontext.Value
		if raw.Kind() != '[' || json.Unmarshal(raw, &items) != nil {
			return fmt.Errorf("%q must be a list", at)
		}
		*into = make([]string, len(items))
		for i, item := range items {
			if err := fill(reflect.ValueOf(&(*into)[i]).Elem(), item, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case *map[string]string:
		var items map[string]jsontext.Value
		if raw.Kind() != '{' || json.Unmarshal(raw, &items) != nil {
			return fmt.Errorf("%q must be an object", at)
		}
		*into = make(map[string]string, len(items))
		for name, item := range items {
			text, ok := looseText(item)
			if !ok {
				return fmt.Errorf("%q holds a value for %q that is not text", at, protocol.Clean(name, 60))
			}
			(*into)[name] = text
		}
	default:
		// A field of a new kind has to be read here. Passed over, it would be
		// left empty and the call would do something else than it was asked.
		return fmt.Errorf("%q is a field this server cannot read", at)
	}
	return nil
}

// looseText is a text, a number or a switch as the text a person would type: a
// model writes "1", 1 and true, and means the same by each.
func looseText(raw jsontext.Value) (string, bool) {
	switch raw.Kind() {
	case '"':
		var s string
		err := json.Unmarshal(raw, &s)
		return s, err == nil
	case 't', 'f', '0':
		return string(raw), true
	default:
		return "", false
	}
}

// sentence is an error as a sentence: it begins with a capital and ends with a
// full stop.
func sentence(err error) string {
	text := strings.TrimSpace(err.Error())
	first, size := utf8.DecodeRuneInString(text)
	// A name in front, of a field or a file, is written the way it is.
	if word, _, _ := strings.Cut(text, " "); !strings.ContainsAny(word, "_[./\\-") {
		text = string(unicode.ToUpper(first)) + text[size:]
	}
	if !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "?") {
		text += "."
	}
	return text
}
