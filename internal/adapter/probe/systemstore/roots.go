package systemstore

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// Roots builds the source of the roots this program checks a server it FETCHES
// FROM with - the server of an automatic configuration script over https - or
// returns nil on a platform whose store this package cannot read without the
// network.
//
// WHY A POOL OF OUR OWN - OBS259, measured by probe S40 on 2026-12-08. A TLS
// client with no RootCAs hands the server's certificate to the platform's
// verifier, and on Windows that verifier built the chain with nothing keeping it
// off the network: a script server that sent only its own certificate made
// Windows fetch the missing one from the address that certificate names, before
// the script arrived. That is a connection outside the allowed set, inviolable
// rule 16. On macOS the system tried the same and skipped it only because the
// address was a local one. A pool handed in as RootCAs keeps crypto/x509 on its
// own verifier, which fetches nothing - src/crypto/x509/verify.go of Go 1.27.4,
// read 2026-12-08: the platform verifier runs only for no Roots or the system
// pool.
//
// THE PRICE, SAID RATHER THAN FOUND LATER. What Windows would fetch, this does
// not: a server that leaves out a certificate in between, and a root in
// Microsoft's program this machine has not downloaded yet, are refused here and
// accepted there - and the fetch says so in its own words. In the other, rarer
// direction the Disallowed store and the properties Windows keeps on a root are
// not applied, so a script may be read that Windows would not fetch - an
// ASSESSMENT, not a measurement.
//
// THE STORE IS THE ONE L5 SHOWS. Windows: the current user's logical Root store,
// which holds the machine's roots as well - measured 2026-12-08, 94 and 94 with
// none of the machine's missing. Linux: the bundle the system-store row reads
// (ADR104) and every file in Go's two directories, the way Go reads them.
// SSL_CERT_FILE and SSL_CERT_DIR are not followed, decided by the owner
// 2026-12-08 as they were for the row.
//
// NIL ON macOS, decided by the owner 2026-12-08: this program has no reader of
// that store yet, which is M3, and the platform's verifier is the very thing
// that reaches out. The fetch then refuses https and says why - OBS260.
func Roots(source file.Source, files file.List) func() (*x509.CertPool, error) {
	return platformRoots(source, files)
}

// bundleRoots builds the pool from a store kept as files - Linux, ADR104.
//
// EVERYTHING THAT STOPS THE READ IS AN ERROR, NEVER A SMALLER POOL. A pool
// missing part of the store could only refuse a server the store trusts, and the
// refusal would name the server's authority when the fault is a directory here
// that could not be read.
func bundleRoots(source file.Source, files file.List, l layout) func() (*x509.CertPool, error) {
	return func() (*x509.CertPool, error) {
		if source == nil || files == nil {
			return nil, errors.New("this program was built without a way to read files here")
		}
		path, bundle, err := probe.FirstBundle(source, l.bundles)
		switch {
		case path == "":
			return nil, errors.New(noBundle)
		case err != nil:
			return nil, fmt.Errorf("the CA bundle at %s could not be read: %w", path, err)
		}
		more, directory, err := probe.DirectoryAnchors(source, files, l.directories)
		if err != nil {
			return nil, fmt.Errorf("%s could not be read in full: %w", directory, err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(bytes.Join([][]byte{bundle, more}, []byte{'\n'}))
		return pool, nil
	}
}
