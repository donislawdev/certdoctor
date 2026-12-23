package cert

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// FuzzDecode holds what the decoder promises for any bytes at all (ADR141
// point 9): it does not fall over, it answers with an outcome or a refusal
// and nothing else, an outcome speaks only the closed vocabularies, its data
// marshals, and every word in it is UTF-8.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		fixtureLeaf + fixtureIntermediate + fixtureRoot,
		fixtureIntermediate + fixtureLeaf + fixtureKey,
		fixtureNegativeSerial + fixtureMD5,
		"-----BEGIN CERTIFICATE-----\nMII\n", `["MIIB"]`, "MIIBAA==", "\x30\x82\x01\x00", "",
	} {
		f.Add([]byte(seed))
	}
	f.Add(der(f, fixtureLeaf))
	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := Decode(raw, now)
		if err != nil {
			var refusal *spec.Refusal
			if !errors.As(err, &refusal) || !utf8.ValidString(refusal.Reason) {
				t.Fatalf("Decode gave %v, which is not a refusal in UTF-8", err)
			}
			return
		}
		data, err := json.Marshal(out.Data)
		if err != nil {
			t.Fatalf("the data does not marshal: %v", err)
		}
		// The encoder writes this escape only in place of a byte that is not
		// text, and the character itself as it stands.
		if bytes.Contains(data, []byte(`\ufffd`)) {
			t.Fatalf("the data carries bytes that are not text: %s", data)
		}
		if broken := out.Breach(); broken != "" {
			t.Fatal(broken)
		}
	})
}
