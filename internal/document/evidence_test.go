package document

import (
	"strings"
	"testing"
)

// TestEachFindingCarriesTheEvidenceTheReportGives reads the evidence of every
// layer out of the three reports the tests draw from - the facts in testdata,
// as certdoctor wrote them.
func TestEachFindingCarriesTheEvidenceTheReportGives(t *testing.T) {
	for _, c := range []struct {
		file      string
		chain     int
		version   string
		alpn      string
		heldBy    int
		notHeldBy int
	}{
		{"example-com.json", 4, "TLS 1.3", "h2", 11, 1},
		{"untrusted-root.json", 2, "TLS 1.2", "http/1.1", 0, 11},
		{"wrong-host.json", 3, "TLS 1.2", "http/1.1", 13, 0},
	} {
		r := read(t, c.file)
		l0, l1, l2, l3, l4, l5 := r.Layers[0], r.Layers[1], r.Layers[2], r.Layers[3], r.Layers[4], r.Layers[5]

		// L0: one variable set on the machine that wrote them, and 24 nobody set.
		if len(l0.NotSet) != 24 || len(l0.Findings) != 1 || l0.Findings[0].Variable == nil ||
			l0.Findings[0].Variable.Name != "NODE_USE_SYSTEM_CA" || l0.Findings[0].Variable.Value == "" {
			t.Errorf("%s: L0 sets apart %d names and keeps %+v", c.file, len(l0.NotSet), l0.Findings)
		}
		// L1: three views, the system's without a resolver to name.
		if len(l1.Findings) != 3 || l1.Findings[0].Lookup == nil || l1.Findings[0].Lookup.Resolver == "" ||
			l1.Findings[2].Lookup == nil || l1.Findings[2].Lookup.Resolver != "" || l1.Findings[0].Lookup.DurationMS <= 0 {
			t.Errorf("%s: L1 read as %+v", c.file, l1.Findings)
		}
		// L2: the notes a proxy setting carries are read with it.
		caveats := 0
		for _, f := range l2.Findings {
			caveats += len(f.Caveats)
		}
		if caveats == 0 {
			t.Errorf("%s: no proxy setting brought its notes", c.file)
		}
		// L3: the port of every attempt.
		for _, f := range l3.Findings {
			if f.Connect == nil || f.Connect.Port != 443 {
				t.Errorf("%s: L3 read as %+v", c.file, f)
			}
		}
		// L4: what was negotiated, and the chain on the first address alone.
		h := l4.Findings[0].Handshake
		if h == nil || !h.Completed || h.Version != c.version || h.ALPN != c.alpn || h.Cipher == "" || len(h.Chain) != c.chain {
			t.Fatalf("%s: L4 read as %+v", c.file, h)
		}
		leaf := h.Chain[0]
		if leaf.Subject == "" || leaf.Issuer == "" || len(leaf.Names) == 0 || leaf.Authority ||
			!strings.HasPrefix(leaf.NotBefore, "20") || leaf.Fingerprint == "" || !h.Chain[len(h.Chain)-1].Authority {
			t.Errorf("%s: the chain read as %+v", c.file, h.Chain)
		}
		for _, f := range l4.Findings[1:] {
			if f.Handshake == nil || len(f.Handshake.Chain) != 0 {
				t.Errorf("%s: a second address carries a chain", c.file)
			}
		}
		// L5: who signed it, and the note that is on every such row.
		a := l5.Findings[0].Authority
		if a == nil || a.Issuer == "" || a.LeafFingerprint != leaf.Fingerprint || len(a.HeldBy) != c.heldBy ||
			len(a.NotHeldBy) != c.notHeldBy || a.Caveat == "" {
			t.Errorf("%s: L5 read as %+v", c.file, a)
		}
	}
}

// TestOnlyASentenceOfNothingButTheNameIsSetApart holds the rule of ADR137 in
// the window: a variable goes into the paragraph of names only when its
// finding says nothing more than that it is absent. Each case that must stay a
// row is the canary of one part of the rule.
func TestOnlyASentenceOfNothingButTheNameIsSetApart(t *testing.T) {
	for _, c := range []struct {
		label, finding string
		setApart       bool
	}{
		{"absent, by default, in L0's words",
			`{"kind":"environment_variable","summary":"HTTPS_PROXY is not set","source":"default","environment_variable":{"name":"HTTPS_PROXY","value":null,"set":false}}`, true},
		{"set to nothing",
			`{"kind":"environment_variable","summary":"HTTPS_PROXY is set to nothing","source":"configured","environment_variable":{"name":"HTTPS_PROXY","value":"","set":true}}`, false},
		{"a sentence that says more",
			`{"kind":"environment_variable","summary":"HTTPS_PROXY is not set, and curl reads it","source":"default","environment_variable":{"name":"HTTPS_PROXY","value":null,"set":false}}`, false},
		{"known from elsewhere than the default",
			`{"kind":"environment_variable","summary":"HTTPS_PROXY is not set","source":"detected","environment_variable":{"name":"HTTPS_PROXY","value":null,"set":false}}`, false},
		{"another variable's sentence",
			`{"kind":"environment_variable","summary":"HTTP_PROXY is not set","source":"default","environment_variable":{"name":"HTTPS_PROXY","value":null,"set":false}}`, false},
		{"not a variable",
			`{"kind":"tcp_connect","summary":"HTTPS_PROXY is not set","source":"default","tcp_connect":{"port":443}}`, false},
	} {
		r, err := Decode([]byte(`{"layers":[{"id":"L0","findings":[` + c.finding + `]}]}`))
		if err != nil {
			t.Fatalf("%s: %v", c.label, err)
		}
		l := r.Layers[0]
		if got := len(l.NotSet) == 1 && len(l.Findings) == 0; got != c.setApart {
			t.Errorf("%s: set apart %v (names %v, rows %d), want %v", c.label, got, l.NotSet, len(l.Findings), c.setApart)
		}
	}
}

// TestTheProxyLayersBodiesAreReadWithTheirNotes reads the three bodies of L2
// none of the reports in testdata carries - a proxy that applies, a PAC
// script's answer, a proxy asked about sign-in - each with its notes, and the
// inspection product a signer can be named as.
func TestTheProxyLayersBodiesAreReadWithTheirNotes(t *testing.T) {
	r, err := Decode([]byte(`{"layers":[{"id":"L2","findings":[
		{"kind":"proxy_stack","summary":"s","proxy_stack":{"selected":{"address":"proxy.example:8080"},
			"bypass_rules":[{"rule":"curl","bypasses":true},{"rule":"dotnet","bypasses":false}],"caveats":["a"]}},
		{"kind":"proxy_stack","summary":"s","proxy_stack":{"selected":null,"bypass_rules":null,"caveats":[]}},
		{"kind":"pac_script","summary":"s","pac_script":{"selected":{"kind":"PROXY","endpoint":"proxy.example:3128"},
			"asked":["intranet.example"],"caveats":["b"]}},
		{"kind":"pac_script","summary":"s","pac_script":{"selected":{"kind":"DIRECT","endpoint":""},"asked":[],"caveats":[]}},
		{"kind":"pac_script","summary":"s","pac_script":{"selected":null,"asked":null,"caveats":["c"]}},
		{"kind":"proxy_challenge","summary":"s","proxy_challenge":{"endpoint":"proxy.example:8080","asked":true,
			"schemes":[{"scheme":"Negotiate","realm":"x"},{"scheme":"Basic","realm":"y"}],"caveats":["d"]}}]},
		{"id":"L5","findings":[{"kind":"signing_authority","summary":"s","signing_authority":{"issuer":"CN=mitmproxy",
			"leaf_fingerprint_sha256":"ff","trusting_stores":[],"refusing_stores":["git x"],"caveat":"n",
			"inspection":{"product":"mitmproxy","matched_attribute":"CN"}}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f := r.Layers[0].Findings
	if p := f[0].Proxy; p == nil || p.Selected != "proxy.example:8080" || len(p.Readings) != 2 ||
		!p.Readings[0].Bypasses || p.Readings[1].Bypasses || p.Readings[1].Rule != "dotnet" || len(f[0].Caveats) != 1 {
		t.Errorf("a proxy that applies read as %+v, notes %v", f[0].Proxy, f[0].Caveats)
	}
	if p := f[1].Proxy; p == nil || p.Selected != "" || p.Readings != nil {
		t.Errorf("a place naming no proxy read as %+v", p)
	}
	for i, want := range []string{"PROXY proxy.example:3128", "DIRECT", ""} {
		if s := f[2+i].Script; s == nil || s.Selected != want {
			t.Errorf("script %d read as %+v, want it to send the target to %q", i, s, want)
		}
	}
	if len(f[2].Script.Asked) != 1 || len(f[2].Caveats) != 1 || len(f[4].Caveats) != 1 {
		t.Errorf("a script's names or notes were lost: %+v", f[2:5])
	}
	if c := f[5].Challenge; c == nil || c.Endpoint != "proxy.example:8080" || len(c.Schemes) != 2 ||
		c.Schemes[0] != "Negotiate" || len(f[5].Caveats) != 1 {
		t.Errorf("a proxy asked about sign-in read as %+v", c)
	}
	if a := r.Layers[1].Findings[0].Authority; a == nil || a.Inspection != "mitmproxy" || a.By != "CN" {
		t.Errorf("the inspection product read as %+v", a)
	}
}

// TestNothingNegotiatedIsReadAsNothing - a handshake that did not finish has
// null for everything negotiated, and the window reads it as empty rather
// than refusing the document.
func TestNothingNegotiatedIsReadAsNothing(t *testing.T) {
	r, err := Decode([]byte(`{"layers":[{"id":"L4","findings":[{"kind":"tls_handshake","summary":"no",
		"tls_handshake":{"completed":false,"version":null,"cipher_suite_name":null,"alpn":null,
		"client_certificate_requested":null,"chain":null}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	h := r.Layers[0].Findings[0].Handshake
	if h == nil || h.Completed || h.Version != "" || h.Cipher != "" || h.ClientCertificate || h.Chain != nil {
		t.Fatalf("read %+v", h)
	}
}
