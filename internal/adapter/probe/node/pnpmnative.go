package node

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is pnpm 12, the first release that is a program of its own rather
// than a script node runs - ADR177, decided by the owner 2026-12-21. Read the
// same day in pnpm 12.30.1 at
// https://github.com/pnpm/pnpm/tree/v12.30.1/pnpm/crates - config/src and
// network/src - and measured beside it with probe S45 on Linux and on Windows.
//
// IT TRUSTS WHAT THIS MACHINE DOES, WHERE EVERY pnpm BEFORE IT TRUSTED WHAT ITS
// NODE DID, so a certificate a team put into the platform's store years ago
// starts to count and one named for node in NODE_OPTIONS stops. ca and cafile
// take the place of that store, both at once when both are there, and
// NODE_EXTRA_CA_CERTS is added to whichever it is.

// pnpmNative writes the row of one pnpm 12.
func (r managerRun) pnpmNative(store report.TrustStore, reading configReading) report.TrustStore {
	s, why := reading.pnpm12(r.env.Target)
	if why == "" && s.off != nil {
		return checksNothing(store, s)
	}
	var extra *givenList
	if why == "" {
		extra, why = reading.extraCertificates(r.env.ExtraCACerts)
	}
	list := s.list
	if why == "" && list == nil && r.env.Platform == "linux" {
		list, why = reading.replacedStore()
	}
	switch {
	case why != "":
		store.NotAssessed = why
		return store
	case list != nil && extra != nil:
		joined := *list
		joined.pem = slices.Concat(list.pem, []byte("\n"), extra.pem)
		joined.beside = append(slices.Clone(list.beside), extra.selector())
		list = &joined
	}
	if list != nil {
		store = r.on(store, *list)
		probe.Verify(&store, list.pem, r.chain, r.now)
		return r.refusingAnAuthority(store)
	}
	if extra != nil {
		if closing := r.onExtra(store, *extra); trusts(closing) {
			return closing
		}
	}
	return r.onThePlatform(store)
}

func trusts(store report.TrustStore) bool {
	return store.TrustsPresentedChain != nil && *store.TrustsPresentedChain
}

// onExtra is the row judged by the certificates NODE_EXTRA_CA_CERTS adds, which
// is the answer when they close the chain by themselves - the platform's store
// has nothing left to decide then.
//
// WINDOWS TAKES ONLY A ROOT FROM THEM and Linux any certificate - measured with
// probe S45, an intermediate alone in the file: the first asks its own verifier
// with the file as the one place a root may come from, and the second treats
// every certificate as an anchor, by the rule that also refuses an authority.
// Nobody measured macOS.
func (r managerRun) onExtra(store report.TrustStore, extra givenList) report.TrustStore {
	store = r.on(store, extra)
	switch r.env.Platform {
	case "linux":
		probe.Verify(&store, extra.pem, r.chain, r.now)
		return r.refusingAnAuthority(store)
	case "windows":
		probe.VerifySelfSignedAnchors(&store, extra.pem, r.chain, r.now)
	}
	return store
}

// onThePlatform points the row at the platform's own store.
func (r managerRun) onThePlatform(store report.TrustStore) report.TrustStore {
	const itReads = "pnpm 12 trusts this machine's own store"
	store.StoreForm = report.StoreSystem
	instance := report.InstanceCurrentUser
	switch r.env.Platform {
	case "windows":
	case "linux":
		var why string
		if instance, why = probe.PlatformBundle(r.ports, pnpmBundles); why != "" {
			store.NotAssessed = itReads + ", and " + why
			return store
		}
	default:
		store.NotAssessed = itReads + ", which this program does not read on this platform yet"
		return store
	}
	store.DefersTo = &report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: instance}
	store.NotAssessed = "it judges by " + report.RuntimeSystemStore + " " + instance
	if r.env.Platform == "linux" && r.serverIsAnAuthority() {
		store.NotAssessed = ""
		return refuseTheAuthority(store)
	}
	return store
}

// pnpmBundles are the files pnpm 12 looks for on Linux, in its order, the first
// that is there being the one it reads - probe_from_env and its list in
// openssl-probe 0.2.1, which rustls-native-certs 0.8.3 asks, read 2026-12-21 at
// https://github.com/rustls/openssl-probe/blob/0.2.1/src/lib.rs. It adds every
// file of the certificate directories to that, which the platform's own row
// weighs too when its bundle refuses.
var pnpmBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/ssl/cert.pem",
	"/opt/etc/ssl/certs/ca-certificates.crt",
	"/etc/ssl/certs/cacert.pem",
}

// refusingAnAuthority takes trust back from a server whose own certificate says
// it is an authority.
//
// pnpm 12 CHECKS THIS BEFORE IT LOOKS AT ANY LIST - CaUsedAsEndEntity in
// rustls-webpki, met in end_entity.rs of 0.103 - and node, OpenSSL and Windows
// do not. Measured with probe S45: a self-signed certificate with CA:TRUE, the
// kind a development server makes for itself, named in cafile was trusted by
// yarn 1 and by pnpm 10 and 11 and refused by pnpm 12, and one with CA:FALSE was
// trusted by all of them. No certificate added to a list changes it.
func (r managerRun) refusingAnAuthority(store report.TrustStore) report.TrustStore {
	if store.TrustsPresentedChain == nil || !r.serverIsAnAuthority() {
		return store
	}
	return refuseTheAuthority(store)
}

func (r managerRun) serverIsAnAuthority() bool {
	if len(r.chain) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(r.chain[0])
	return err == nil && leaf.BasicConstraintsValid && leaf.IsCA
}

func refuseTheAuthority(store report.TrustStore) report.TrustStore {
	refused := false
	store.TrustsPresentedChain, store.TrustFailure = &refused, report.NonconformingCertificate
	store.UnreadableCount, store.Anchor = 0, nil
	store.RefusalDetail = "the server's own certificate says it is a certificate authority (CA:TRUE), and pnpm 12 refuses " +
		"one from a server whatever this list holds"
	return store
}

// pnpm12 is ca and cafile of auth.ini in pnpm's own directory and of the user's
// .npmrc, each taken from the higher file that has it, and both counting. The
// same two in config.yaml or in a variable are not read.
func (r configReading) pnpm12(target probe.Target) (trustSettings, string) {
	p, why := r.nativePlaces()
	if why == "" {
		why = r.perRegistry(target, p.variables, p.auth, p.user)
	}
	if why != "" {
		return trustSettings{}, why
	}
	if off, why := r.pnpmSwitch(p); why != "" || off.off != nil {
		return off, why
	}
	ca, _ := firstOf("ca", p.auth, p.user)
	// NOTHING TO REFUSE: nativeLayer gathers ca out of a file and as text alone.
	inline, _ := r.written(ca)
	if inline != nil && !holdsCertificate(inline.pem) {
		inline = nil
	}
	v, _ := firstOf(keyCAFile, p.auth, p.user)
	path, _ := v.value.(string)
	if path == "" {
		return trustSettings{list: inline}, ""
	}
	text, _, why := r.textAt(path, unreadable)
	if why != "" || !holdsCertificate([]byte(text)) {
		return trustSettings{list: inline}, why
	}
	list := fromFile(path, text, v)
	if inline != nil {
		list.pem = slices.Concat(inline.pem, list.pem)
		list.beside = []string{inline.selector()}
	}
	return trustSettings{list: list}, ""
}

// nativePlaces is where pnpm 12 keeps its settings.
func (r configReading) nativePlaces() (pnpmPlaces, string) {
	dir, _ := r.lookup("PNPM_CONFIG_HOME")
	why := r.onePlace("PNPM_CONFIG_HOME", dir)
	if dir == "" {
		dir, why = r.pnpmDirectory()
	}
	if why != "" {
		return pnpmPlaces{}, why
	}
	return r.pnpmPlaces(dir, false, r.nativeLayer)
}

// holdsCertificate says there is a certificate to take from a list. pnpm 12
// passes over one with none, where node trusts nothing.
func holdsCertificate(pem []byte) bool {
	return bytes.Contains(pem, []byte("-----BEGIN CERTIFICATE-----"))
}

// extraCertificates is the file NODE_EXTRA_CA_CERTS names. One that is not there
// or cannot be read adds nothing.
func (r configReading) extraCertificates(path string) (*givenList, string) {
	const variable = "NODE_EXTRA_CA_CERTS"
	if path == "" {
		return nil, ""
	}
	if why := r.onePlace(variable, path); why != "" {
		return nil, why
	}
	path = filepath.Clean(path)
	text, _, why := r.textAt(path, unreadable)
	if why != "" || !holdsCertificate([]byte(text)) {
		return nil, why
	}
	return fromFile(path, text, configValue{key: variable, from: origin{variable: variable}}), ""
}

// replacedStore is the file SSL_CERT_FILE puts in the place of the platform's
// store on Linux, and nil when neither variable that does so is set.
//
// A FILE WITH NOTHING IN IT IS NOT AN EMPTY LIST. pnpm 12 has Mozilla's
// certificates inside it for when it can build no store at all - tls.rs - so
// what it trusts then is not this file.
func (r configReading) replacedStore() (*givenList, string) {
	if _, set := r.lookup("SSL_CERT_DIR"); set {
		return nil, "SSL_CERT_DIR is set, and pnpm 12 trusts the certificates in the directories it names in place of " +
			"this machine's own store"
	}
	v, set := configValue{key: "SSL_CERT_FILE", from: origin{variable: "SSL_CERT_FILE"}}, false
	var named string
	if named, set = r.lookup(v.key); !set {
		return nil, ""
	}
	if why := r.onePlace(v.key, named); why != "" {
		return nil, why
	}
	path := filepath.Clean(named)
	text, _, why := r.textAt(path, unreadable)
	if why == "" && !holdsCertificate([]byte(text)) {
		why = fmt.Sprintf("SSL_CERT_FILE is %q, which holds no certificate this program can read, and what pnpm 12 "+
			"trusts then is not known here", named)
	}
	return fromFile(path, text, v), why
}

// nativeLayer is one .npmrc as pnpm 12 reads it - npmrc_auth/ini.rs: a key and a
// value to a line, with no sections and no comments after a value. Each ca adds
// to the list, the last cafile counts, and a cafile leads from the directory its
// file is in.
func (r configReading) nativeLayer(path string) (configLayer, string) {
	text, _, why := r.textAt(path, unreadable)
	if why == "" && !utf8.ValidString(text) {
		why = path + ": it is not UTF-8 text, and it is read as UTF-8"
	}
	if why != "" {
		return nil, why
	}
	var layer configLayer
	for _, line := range strings.Split(strings.TrimPrefix(text, string(byteOrderMark)), "\n") {
		key, value, ok := nativeLine(line)
		if !ok {
			continue
		}
		if key, value, why = r.nativeFilled(key, value); why != "" {
			if r.concerns(key) {
				return nil, fmt.Sprintf("%s in %s: %s", key, path, why)
			}
			continue
		}
		if why := r.nativeKeep(&layer, path, key, value); why != "" {
			return nil, why
		}
	}
	return layer, ""
}

// nativeFilled is one line with its variables put in. With a sentence it is the
// key as it was written, for that sentence to name.
func (r configReading) nativeFilled(rawKey, rawValue string) (key, value, why string) {
	key, _, why = r.filled(rawKey)
	if why == "" {
		value, _, why = r.filled(rawValue)
	}
	key = strings.TrimSuffix(key, "[]")
	if why == "" && key == keyStrictSSL && strings.Contains(rawValue, "${") {
		why = switchFromVariable
	}
	if why != "" {
		return strings.TrimSuffix(rawKey, "[]"), "", why
	}
	return key, value, ""
}

// nativeKeep files one key of the file at path the way pnpm 12 keeps it.
func (r configReading) nativeKeep(layer *configLayer, path, key, value string) string {
	from := origin{file: path}
	switch {
	case key == "ca":
		held, _ := layer.own(key)
		list, _ := held.value.([]any)
		layer.set(key, append(list, value), from)
	case key == keyCAFile && value != "":
		leads, why := r.under(filepath.Dir(path), key, value)
		if why != "" {
			return why
		}
		layer.set(key, leads, from)
	case key == keyStrictSSL:
		// ANY OTHER WORD IS AS IF THE KEY WERE NOT THERE, so the file below is
		// asked - which pnpm 11 does not do.
		*layer = slices.DeleteFunc(*layer, func(v configValue) bool { return v.key == key })
		if value == "true" || value == "false" {
			layer.set(key, value == "true", from)
		}
	default:
		layer.set(key, value, from)
	}
	return ""
}

// quotedKey is a key in double quotes, whose "=" is the first after them.
var quotedKey = regexp.MustCompile(`^"(?:[^"\\]|\\.)*"`)

func nativeLine(line string) (key, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == ';' || line[0] == '#' {
		return "", "", false
	}
	if key = quotedKey.FindString(line); key != "" {
		value, ok = strings.CutPrefix(strings.TrimSpace(line[len(key):]), "=")
	} else {
		key, value, ok = strings.Cut(line, "=")
	}
	return unwrapped(key), unwrapped(value), ok
}

// unwrapped takes the quotes off a key or a value - decode_ini_value. Double
// quotes around something that is not a JSON string stay.
func unwrapped(raw string) string {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "'":
		return ""
	case strings.HasPrefix(raw, "'") && strings.HasSuffix(raw, "'"):
		return raw[1 : len(raw)-1]
	case strings.HasPrefix(raw, `"`):
		var text string
		if json.Unmarshal([]byte(raw), &text) == nil {
			return text
		}
	}
	return raw
}
