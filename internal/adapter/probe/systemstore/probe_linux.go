//go:build linux && !android

package systemstore

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// platformProbe reads the distribution's bundle - ADR104. Everything it does is
// in bundle.go, which carries no build tag and is tested everywhere.
func platformProbe(source file.Source, files file.List, now func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return bundleProbe(source, files, linuxLayout, now)
}

// platformRoots reads the same store for a pool - Roots says why. It is wired
// here and built in roots.go, which carries no build tag.
func platformRoots(source file.Source, files file.List) func() (*x509.CertPool, error) {
	return bundleRoots(source, files, linuxLayout)
}
