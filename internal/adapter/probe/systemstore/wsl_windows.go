//go:build windows

package systemstore

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// wslKey is where WSL writes down the distributions this account installed, a
// subkey for each - measured with probe S46 on 2026-12-22 under WSL 3.0.5, and
// read in the same release's src/windows/service/exe/LxssUserSession.cpp and
// DistributionRegistration.cpp at https://github.com/microsoft/WSL.
const wslKey = `Software\Microsoft\Windows\CurrentVersion\Lxss`

// wslWithheld are the variables wsl.exe is started without.
//
// WSLENV names Windows variables to carry into the distribution, and the fixed
// script needs none of them. WSL_UTF8 set to 1 turns wsl.exe's own output from
// UTF-16 into UTF-8, and without it the list of names wsl.go reads has one encoding.
var wslWithheld = []string{"WSLENV", "WSL_UTF8"}

// WSL builds the probe for the distributions in WSL.
//
// without IS probe.Without, handed in the way the curl and node probes take it,
// so nothing here starts a program by itself.
func WSL(without func(...string) probe.Runner, now func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return wslProbe(wslPorts{
		registered: func() ([]string, error) { return registeredDistributions(wslKey) },
		run:        startWSL(without(wslWithheld...)),
	}, now)
}

// startWSL runs the wsl.exe of this Windows with whatever arguments it is given.
func startWSL(run probe.Runner) func(ctx context.Context, args ...string) (probe.Output, error) {
	return func(ctx context.Context, args ...string) (probe.Output, error) {
		executable, err := wslExecutable()
		if err != nil {
			return probe.Output{}, err
		}
		return run(ctx, executable, args...)
	}
}

// windowsKey is where Windows writes down the directory it is installed in.
const windowsKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// wslExecutable is the full path of the wsl.exe Windows ships.
//
// A FULL PATH, because a name would be looked for in PATH, AND NOT FROM
// %SystemRoot%, which any process can set for what it starts. The value asked
// here is the machine's, and only an administrator can change it. The two copies
// of GetSystemDirectoryW in this tree answer the same question and need
// package unsafe, which this does not.
func wslExecutable() (string, error) {
	key, err := openKey(syscall.HKEY_LOCAL_MACHINE, windowsKey)
	if err != nil {
		return "", fmt.Errorf("the directory Windows is installed in could not be looked up: %w", err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	raw, err := registryValue(key, "SystemRoot", syscall.REG_SZ)
	if err != nil {
		return "", fmt.Errorf("the directory Windows is installed in could not be looked up: %w", err)
	}
	return filepath.Join(textOf(raw), "System32", "wsl.exe"), nil
}

// registeredDistributions reads the names of the distributions this account
// installed. A machine without WSL has no such key, and that is no error.
func registeredDistributions(under string) ([]string, error) {
	root, err := openKey(syscall.HKEY_CURRENT_USER, under)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.RegCloseKey(root) }()
	var names []string
	for index := uint32(0); ; index++ {
		var buffer [256]uint16
		length := uint32(len(buffer))
		err := syscall.RegEnumKeyEx(root, index, &buffer[0], &length, nil, nil, nil, nil)
		if errors.Is(err, errNoMoreKeys) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		name, err := installedDistribution(root, syscall.UTF16ToString(buffer[:length]))
		if err != nil {
			return nil, err
		}
		if name != "" {
			names = append(names, name)
		}
	}
}

// errNoMoreKeys is ERROR_NO_MORE_ITEMS of winerror.h, which the standard library
// does not carry.
const errNoMoreKeys = syscall.Errno(259)

// installedDistribution is the name of the distribution one subkey describes,
// and empty for a subkey that describes none that is installed. A value that is
// missing or of another kind leaves nothing to read, which is not installed
// either.
func installedDistribution(root syscall.Handle, subkey string) (string, error) {
	key, err := openKey(root, subkey)
	if err != nil {
		return "", fmt.Errorf("the entry %s: %w", subkey, err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	state, _ := registryValue(key, "State", syscall.REG_DWORD)
	name, _ := registryValue(key, "DistributionName", syscall.REG_SZ)
	return nameWhenInstalled(state, name), nil
}

// openKey opens a registry key for reading.
func openKey(under syscall.Handle, path string) (syscall.Handle, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var key syscall.Handle
	err = syscall.RegOpenKeyEx(under, name, 0, syscall.KEY_READ, &key)
	return key, err
}
