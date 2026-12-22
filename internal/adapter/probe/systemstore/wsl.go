package systemstore

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/fanout"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// This file is the store of each Linux distribution installed in WSL, asked
// from Windows - ADR179, decided by the owner 2026-12-22. It carries no build
// tag, so every rule in it is tested on every platform the tests run on, and
// wsl_windows.go only wires it.
//
// IT IS THE LINUX PLATFORM STORE, JUDGED BY THE RULES IN bundle.go, on files a
// fixed script handed over. A distribution keeps a bundle of its own and takes
// nothing from the Windows stores, so a company's authority that reaches every
// Windows program is missing there until somebody adds it.
//
// A STOPPED DISTRIBUTION IS NOT STARTED - decided by the owner 2026-12-22. Asking
// one anything starts it, a look at its files under \\wsl$ included: measured
// with probe S46 the same day, 1.2 to 1.9 seconds to the first answer and a
// machine left running afterwards. A diagnosis does not start somebody's
// machines, so the row says it was not asked and what to do about it.
//
// THE FILES COME THROUGH wsl.exe AND NOT THROUGH \\wsl$, and that is measured
// too: in Fedora 44 that share answered "not found" for /etc/os-release and for
// all of /etc/ssl/certs, which are links, while cat inside the distribution read
// them.

// wslPorts are the two ways this machine is asked about WSL.
type wslPorts struct {
	// registered lists the distributions this account installed, and none on a
	// machine without WSL.
	registered func() ([]string, error)
	// run starts wsl.exe with these arguments.
	run func(ctx context.Context, args ...string) (probe.Output, error)
}

// The sentences of a row whose distribution was not asked. NONE NAMES THE
// DISTRIBUTION, because the row does, and a person with four of them reads one
// sentence once.
const (
	wslStopped = "this distribution is not running, and reading its store would start it - start it and run this " +
		"again to have its store judged"
	wslUnlisted = "wsl.exe could not say which distributions are running (%s), and asking one that is stopped would " +
		"start it, so its store was not read"
)

// wslProbe builds the probe that writes one row for each distribution.
//
// NOTHING IS STARTED ON A MACHINE WITH NO DISTRIBUTION. Windows ships a wsl.exe
// that offers to install WSL, so the registry is asked first and wsl.exe only
// when it names a distribution.
func wslProbe(ports wslPorts, now func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return func(ctx context.Context, chain [][]byte) ([]report.TrustStore, error) {
		names, err := ports.registered()
		if err != nil {
			return nil, fmt.Errorf("the list of WSL distributions this account installed could not be read: %w", err)
		}
		names = slices.DeleteFunc(names, ofDockerDesktop)
		if len(names) == 0 {
			return nil, nil
		}
		slices.Sort(names)
		running, unlisted := runningDistributions(ctx, ports)
		at := now()
		// SIDE BY SIDE, AND EVERY ONE IS WAITED FOR. Each start is bounded by the
		// runner, which stops waiting a little after ctx ends.
		stores, _, err := fanout.Within(context.WithoutCancel(ctx), len(names), func(i int) report.TrustStore {
			store := report.TrustStore{
				Runtime:   report.RuntimeWSL,
				Instance:  names[i],
				StoreForm: report.StoreSystem,
				// NOTHING SELECTS A PLATFORM STORE - bundleProbe says why.
				SelectedBy: []string{},
			}
			switch {
			case unlisted != "":
				store.NotAssessed = fmt.Sprintf(wslUnlisted, unlisted)
			case !slices.Contains(running, names[i]):
				store.NotAssessed = wslStopped
			default:
				askDistribution(ctx, &store, ports, chain, at)
			}
			return store
		})
		return stores, err
	}
}

// ofDockerDesktop says a distribution is Docker Desktop's own, which gets no row.
//
// NOBODY WORKS IN IT AND IT IS NOT THEIRS TO REPAIR. It holds the Docker engine,
// and Docker Desktop hands that engine the authorities of the Windows stores
// itself - https://docs.docker.com/desktop/troubleshoot-and-support/faqs/windowsfaqs/
// read 2026-12-22. Older releases kept a second one, docker-desktop-data -
// https://docs.docker.com/desktop/release-notes/ read the same day. A container
// has a store of its own, and this program answers for it when it is run inside
// the container.
func ofDockerDesktop(name string) bool {
	return strings.EqualFold(name, "docker-desktop") || strings.EqualFold(name, "docker-desktop-data")
}

// runningDistributions names the distributions running now, or says why that is
// not known.
//
// ONLY A ZERO EXIT IS A LIST. The one this was measured with, 3.0.5, answers
// nothing and 0 when none runs. An older one may say so in a sentence, which is
// translated, and a sentence is never read here - inviolable rule 19.
//
// A DISTRIBUTION STOPPING BETWEEN THIS ANSWER AND THE QUESTION AFTER IT IS
// STARTED AGAIN BY THAT QUESTION. WSL has no way to ask only a running one, and
// the gap is a fraction of a second.
func runningDistributions(ctx context.Context, ports wslPorts) (names []string, unlisted string) {
	out, err := ports.run(ctx, "--list", "--running", "--quiet")
	switch {
	case err != nil:
		return nil, err.Error()
	case out.ExitCode != 0:
		return nil, fmt.Sprintf("it ended with code %d", out.ExitCode)
	}
	for line := range strings.Lines(fromUTF16(out.Stdout)) {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, ""
}

// wslInstalled is LxssDistributionStateInstalled. A distribution being installed
// or removed has another state, and its store is not one anybody uses.
const wslInstalled = 1

// nameWhenInstalled reads the two values WSL keeps about a distribution, its
// state and its name, and is empty for one that is not installed.
func nameWhenInstalled(state, name []byte) string {
	if len(state) != 4 || binary.LittleEndian.Uint32(state) != wslInstalled {
		return ""
	}
	return textOf(name)
}

// textOf decodes a registry string, which ends with a NUL when whoever wrote it
// put one there.
func textOf(raw []byte) string {
	text, _, _ := strings.Cut(fromUTF16(string(raw)), "\x00")
	return text
}

// byteOrderMark is U+FEFF, which a UTF-16 text may begin with.
const byteOrderMark = rune(0xFEFF)

// fromUTF16 decodes what wsl.exe writes for itself, UTF-16 with the low byte
// first and no byte order mark - measured with probe S46, 2026-12-22. A mark is
// dropped if one ever comes.
func fromUTF16(s string) string {
	units := make([]uint16, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		units = append(units, uint16(s[i])|uint16(s[i+1])<<8)
	}
	return strings.TrimPrefix(string(utf16.Decode(units)), string(byteOrderMark))
}

// askDistribution reads one running distribution's store and judges the chain
// with it - the rules and the sentences are bundle.go's.
//
// THE DIRECTORIES BESIDE THE BUNDLE ARE A SECOND QUESTION, asked only when the
// bundle refused for want of a signer, because that is the only time anything
// lists them. Each question is a start of wsl.exe, 0.2 to 0.4 seconds measured
// with S46 and again with these scripts, 2026-12-22.
func askDistribution(ctx context.Context, store *report.TrustStore, ports wslPorts, chain [][]byte, at time.Time) {
	found, err := readDistribution(ctx, ports, store.Instance, bundleScript)
	if err != nil {
		store.NotAssessed = fmt.Sprintf("this distribution's store could not be read: %v", err)
		return
	}
	store.SourceFolder = found.folder
	var beside handedOver
	var asked bool
	var failed error
	list := func(directory string) ([]string, error) {
		if !asked {
			asked = true
			beside, failed = readDistribution(ctx, ports, store.Instance, directoryScript)
		}
		if failed != nil {
			return nil, failed
		}
		return beside.in(directory)
	}
	source := func(path string) (io.ReadCloser, error) {
		// ONLY A FILE THE FIRST SCRIPT DID NOT FIND IS LOOKED FOR IN THE SECOND
		// ANSWER. A bundle nobody may read is there, and "there is no bundle" would
		// send a person to install one.
		file, err := found.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			return beside.open(path)
		}
		return file, err
	}
	assess(store, source, list, linuxLayout, chain, at)
}

// readDistribution runs one of the two scripts and takes its answer apart.
func readDistribution(ctx context.Context, ports wslPorts, name, script string) (handedOver, error) {
	out, err := ports.run(ctx, "-d", name, "--exec", "/bin/sh", "-c", script)
	switch {
	case err != nil:
		return handedOver{}, err
	case out.Truncated:
		// WHAT ARRIVED IS NOT READ AS THE WHOLE. A certificate past the cut would
		// be reported missing.
		return handedOver{}, probe.ErrDirectoryTooLarge
	case out.ExitCode != 0:
		return handedOver{}, fmt.Errorf("the command that reads it there ended with code %d", out.ExitCode)
	}
	return takeApart(out.Stdout)
}

// errUnexpected is an answer that is not in the form the scripts write.
var errUnexpected = errors.New("its answer was not in the form this program asked for")
