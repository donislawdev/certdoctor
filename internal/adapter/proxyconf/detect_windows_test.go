//go:build windows

package proxyconf

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// errorInvalidParameter is ERROR_INVALID_PARAMETER from winerror.h.
const errorInvalidParameter = 87

// TestTheRealCallIsReachedAndItsFailureRead asks the real procedure with no
// search named, which Windows refuses at once without asking anybody - measured
// 2026-12-09 on Windows 11 for flags 0, 4 and 0x80000000. It proves the library,
// the procedure, the pointer handed out and the error read back are wired, which
// no fake can.
func TestTheRealCallIsReachedAndItsFailureRead(t *testing.T) {
	ask, err := asker()
	if err != nil {
		t.Fatalf("winhttp.dll: %v", err)
	}
	if got := ask(0); !got.failed || got.code != errorInvalidParameter || got.url != "" {
		t.Errorf("asking with no search came back %+v, want error %d", got, errorInvalidParameter)
	}
}

// TestTheSwitchIsReadFromARegistryThatCanBeRead: on any Windows that lets a
// user read HKLM\SOFTWARE the switch is either set or not, and unknown here
// would mean the reading itself is broken.
func TestTheSwitchIsReadFromARegistryThatCanBeRead(t *testing.T) {
	if got := disableWpad(); got == proxy.Unasked {
		t.Errorf("DisableWpad could not be read on this machine")
	}
}
