//go:build !windows

package systemstore

import (
	"context"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// WSL has nothing to ask outside Windows. Inside a distribution this program is
// a Linux program, and the distribution's store is the platform's own there.
func WSL(func(...string) probe.Runner, func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return nil
}
