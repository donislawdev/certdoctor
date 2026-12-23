package jwt

import (
	"encoding/json"
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// FuzzDecode holds what the decoder promises for any bytes at all (ADR141
// point 9): it does not fall over, it answers with an outcome or a refusal and
// never with anything else, an outcome speaks only the closed vocabularies,
// its data marshals, and every word in it is UTF-8 - so the document the
// command line writes says what the decoder said, not what encoding/json made
// of it.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		signed(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"a","exp":1790000000,"iat":"x"}`, 32),
		signed(`{"alg":"ES256","a":1,"a":2}`, `{"nbf":1e400,"b":{"c":1,"c":2}}`, 70),
		b64(`{"alg":"none"}`) + "." + b64("\xff\xfe") + ".",
		b64(`{"alg":"RSA-OAEP","enc":"A256GCM"}`) + ".a2V5.aXY.Y2lwaGVy.dGFn",
		b64(`{"alg":"HS256","b64":false}`) + "..c2ln",
		"Bearer 'eyJ.eyJ.sig'", "a.b", "", "....",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := Decode(raw, now)
		if err != nil {
			var refusal *spec.Refusal
			if !errors.As(err, &refusal) || !utf8.ValidString(refusal.Reason) {
				t.Fatalf("Decode gave %v, which is not a refusal in UTF-8", err)
			}
			return
		}
		if _, err := json.Marshal(out.Data); err != nil {
			t.Fatalf("the data does not marshal: %v", err)
		}
		if broken := out.Breach(); broken != "" {
			t.Fatal(broken)
		}
	})
}
