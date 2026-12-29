package openssl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
	"github.com/donislawdev/certdoctor/internal/core/report"
)

// withheld are the variables every openssl this probe starts goes without - the
// two curl and python go without, for the same reasons: SSLKEYLOGFILE names a
// file OpenSSL may write, against inviolable rule 14, and OPENSSL_CONF names a
// configuration that can load a module of native code.
var withheld = []string{"SSLKEYLOGFILE", "OPENSSL_CONF"}

// Probe builds the L5 probe for openssl.
//
// start makes the runner from the variables to withhold, and this package names
// them, as for curl, node and python.
func Probe(disk file.Disk, start func(withheld ...string) probe.Runner, pathDirs []string, env Environment,
	now func() time.Time) func(context.Context, [][]byte) ([]report.TrustStore, error) {
	return func(ctx context.Context, chain [][]byte) ([]report.TrustStore, error) {
		m := machine{disk: disk, run: start(withheld...), env: env}
		var stores []report.TrustStore
		for _, program := range probe.Binaries(disk.Source, disk.Resolve, pathDirs, "openssl.exe", "openssl") {
			stores = append(stores, m.storeFor(ctx, program, chain, now()))
		}
		return stores, nil
	}
}

// machine is what one run of the probe reads this machine through.
type machine struct {
	disk file.Disk
	run  probe.Runner
	env  Environment
}

// storeFor writes the row of one openssl.
func (m machine) storeFor(ctx context.Context, program string, chain [][]byte, now time.Time) report.TrustStore {
	store := report.TrustStore{
		Runtime: report.RuntimeOpenSSL,
		// THE PATH IS THE IDENTITY, as for curl and python - two of them differ by
		// nothing else a person could tell them apart by.
		Instance:   program,
		SelectedBy: []string{"PATH"},
		StoreForm:  report.StoreSystem,
	}
	b, why := m.ask(ctx, program)
	if why != "" {
		store.NotAssessed = why
		return store
	}
	p, why := m.placesOf(b)
	store.SelectedBy = append(store.SelectedBy, p.settings...)
	if why != "" {
		store.NotAssessed = why
		return store
	}
	held, why := m.listFile(ctx, b, p.files)
	if why != "" {
		store.NotAssessed = why
		return store
	}
	if held.path != "" {
		store.StoreForm = report.StoreFile
		store.StorePath = probe.AsPlatformSpells(m.disk.Source, m.disk.Resolve, m.env.Platform, held.path)
		store.FileEnd = held.end
	}
	m.judge(ctx, &store, question{build: b, list: held, places: p, chain: chain, now: now})
	return store
}

// ask reads which build this is and the folder it was built for, or says why
// nothing further can be asked of it.
func (m machine) ask(ctx context.Context, program string) (build, string) {
	out, err := m.run(ctx, program, "version", "-v", "-d")
	switch {
	case err != nil:
		return build{}, fmt.Sprintf("it could not be asked which folder it was built for: %v", err)
	case out.ExitCode != 0:
		return build{}, fmt.Sprintf("it ended with code %d when asked which folder it was built for", out.ExitCode)
	}
	b := identityOf(program, out.Stdout)
	switch {
	case b.folder == "":
		return build{}, "it does not say which folder it was built for, so which list it reads is undetermined"
	case b.name != nameOpenSSL && !b.isApples(m.env.Platform):
		return build{}, "it is built on a library other than OpenSSL, and which list such a build reads was not measured"
	}
	return b, ""
}

// list is a file of authorities this openssl reads: its certificates, each once,
// and how the file ends, for the command that would append to it.
type list struct {
	path string
	pem  []byte
	end  report.FileEnd
}

// listFile is the file this openssl reads its list from, or no file when there is
// none. The sentence is there when a file stands where its list should be and it
// cannot be said to read it.
func (m machine) listFile(ctx context.Context, b build, files []string) (list, string) {
	ownPlace := ""
	for number, name := range files {
		held, why := m.readList(ctx, b, name)
		if held.path != "" {
			return held, ""
		}
		if number == 0 {
			ownPlace = why
		}
	}
	return list{}, ownPlace
}

// readList reads one file and asks this openssl whether it reads it too.
//
// A FILE WITH NO CERTIFICATE IN IT IS NO LIST, and neither is one that is not
// there: OpenSSL goes on to its directory after both, measured by S52.
func (m machine) readList(ctx context.Context, b build, name string) (list, string) {
	text, err := probe.ReadText(m.disk.Source, name)
	switch {
	case errors.Is(err, fs.ErrNotExist), err == nil && !strings.Contains(text, "CERTIFICATE-----"):
		return list{}, ""
	case err != nil:
		return list{}, fmt.Sprintf("it reads its list from %s, which this program could not read (%v), so what it makes "+
			"of the chain is undetermined", name, err)
	case len(probe.TrustedCertificates([]byte(text))) > 0:
		return list{}, fmt.Sprintf("%s, which it reads its list from, holds certificates under the label TRUSTED "+
			"CERTIFICATE, each with a list of the uses it is trusted for, and this program does not weigh those, so what it "+
			"makes of the chain is undetermined", name)
	}
	if why := m.unread(ctx, b, onlyTheFile, name); why != "" {
		return list{}, why
	}
	return list{path: name, pem: probe.EachOnce(nil, []byte(text)), end: probe.EndOf([]byte(text))}, ""
}

// The switches that leave openssl verify one half of its default list -
// -no-CApath and -no-CAfile, there since OpenSSL 1.1.0 (apps/lib/opt.c and
// openssl-verify in the openssl-4.1 branch, read 2026-12-29).
const (
	onlyTheFile      = "-no-CApath"
	onlyTheDirectory = "-no-CAfile"
)

// unread asks this openssl to check the first certificate of its own list against
// that list, and says why the list is not one it reads, or nothing when it is.
//
// WHY THAT CERTIFICATE. It stands in the list, so an openssl that read the list
// accepts it, and one that did not has never heard of it. Measured with probe S52
// on 2026-12-29 from OpenSSL 1.1.1 to 4.1 in ten distributions and in six
// copies on Windows: code 0 for the file read, and code 2 for a file it does not
// read, for the right file with one damaged certificate at its end and for a copy
// of the program moved elsewhere.
//
// WHAT IT CANNOT TELL, NAMED: a build that prints one folder and reads another list
// opening with the same certificate. SUSE's is the one such build found, and
// defaults knows where it reads.
//
// ONLY ONE HALF OF THE LIST IS LEFT IN PLACE, because the other often holds the
// same certificates: with both, Debian accepted the first certificate of a file it
// had dropped. THE OTHER TWO SWITCHES take the date and the place in a chain out
// of the question, which is only whether the list was read.
//
// THE openssl OF macOS IS NOT ASKED. It would hand the certificate to the system,
// which answers for its own store and may go to the network for it.
func (m machine) unread(ctx context.Context, b build, half, name string) string {
	if b.isApples(m.env.Platform) {
		return ""
	}
	out, err := m.run(ctx, b.path, "verify", half, "-no_check_time", "-partial_chain", name)
	switch {
	case err != nil:
		return fmt.Sprintf("it could not be asked whether it reads %s: %v", name, err)
	case out.ExitCode != 0:
		return fmt.Sprintf("it does not accept a certificate from %s, where its list should be, so it does not use that "+
			"list as it stands - OpenSSL drops a whole file over one damaged certificate in it - and what it makes of the "+
			"chain is undetermined", name)
	}
	return ""
}

// question is what one row is judged from: the openssl, the file it reads, the
// other places it looks in, and the chain the server presented.
type question struct {
	build  build
	list   list
	places places
	chain  [][]byte
	now    time.Time
}

// judge writes what this openssl makes of the chain: by its file, and by its
// directories of hashed names when the file does not close it.
func (m machine) judge(ctx context.Context, store *report.TrustStore, q question) {
	blank := *store
	if q.list.path != "" {
		probe.VerifySelfSignedAnchors(store, q.list.pem, q.chain, q.now)
		if !wantsASigner(store) {
			return
		}
	}
	if relative := q.places.relative; relative != "" {
		probe.Undetermined(store, directoryVariable+" names "+relative+", a relative directory openssl looks up from "+
			"wherever it starts, so what it makes of the chain is undetermined")
		return
	}
	directory, stopped, err := probe.HashedAnchors(m.disk.Source, m.disk.Files, q.places.dirs)
	switch {
	case err != nil:
		probe.Undetermined(store, fmt.Sprintf("it also reads the directory %s, which this program could not read in full "+
			"(%v), so what it makes of the chain is undetermined", stopped, err))
	case len(directory) > 0:
		m.judgeDirectory(ctx, store, blank, q, directory)
	case q.list.path == "":
		probe.Undetermined(store, noList(q.build, q.places, m.env.Platform))
	}
	if wantsASigner(store) && q.build.isApples(m.env.Platform) {
		probe.Undetermined(store, appleAsksTheSystem)
	}
}

// judgeDirectory weighs the directories of hashed names beside the file. They can
// add an authority and never take one away, so beside a file they matter only when
// they close the chain - and then the row rests on them, and this openssl is asked
// about the very entry that closes it. blank is the row before anything was judged.
//
// A CERTIFICATE UNDER OpenSSL'S OWN LABEL STOPS A REFUSAL AND PROVES NOTHING. The
// directory SUSE fills holds only those - S52, 163 of 163 - each with a list of
// uses this program does not weigh, so one that would close the chain leaves the
// answer open, and when none would, the refusal stands.
func (m machine) judgeDirectory(ctx context.Context, store *report.TrustStore, blank report.TrustStore, q question,
	directory []byte) {
	with := func(lists ...[]byte) report.TrustStore {
		judged := blank
		probe.VerifySelfSignedAnchors(&judged, probe.EachOnce(nil, append(lists, q.list.pem)...), q.chain, q.now)
		return judged
	}
	if both := with(directory); q.list.path == "" || !wantsASigner(&both) {
		*store = both
		entry := m.entry(q.places.dirs, func(text []byte) bool {
			alone := with(text)
			return !wantsASigner(&alone)
		})
		if why := m.unread(ctx, q.build, onlyTheDirectory, entry); why != "" {
			probe.Undetermined(store, why)
			return
		}
	}
	if !wantsASigner(store) {
		return
	}
	if open := with(directory, probe.TrustedCertificates(directory)); !wantsASigner(&open) {
		probe.Undetermined(store, strings.Join(q.places.dirs.Paths, " or ")+" holds an authority that closes this chain "+
			"under the label TRUSTED CERTIFICATE, with a list of the uses it is trusted for, and this program does not weigh "+
			"those, so what it makes of the chain is undetermined")
	}
}

// entry is the file of the directories whose certificate closes the chain, or any
// of them when no single one does.
func (m machine) entry(dirs probe.CADirectories, closes func(text []byte) bool) string {
	if name := probe.HashedEntry(m.disk.Source, m.disk.Files, dirs, closes); name != "" {
		return name
	}
	return probe.HashedEntry(m.disk.Source, m.disk.Files, dirs, func([]byte) bool { return true })
}

// wantsASigner says the list judged so far does not close the chain for want of an
// authority, or could not say - the two answers another place could still change.
func wantsASigner(store *report.TrustStore) bool {
	return store.TrustsPresentedChain == nil || store.TrustFailure == report.UnknownAuthority
}

// appleAsksTheSystem is why a refusal by the list of macOS's own openssl is no
// answer. Measured on macOS 27.2 with probe S52: example.com, checked against a
// file with one foreign root, still came back trusted, and with
// OPENSSL_X509_TEA_DISABLE=1 it was refused. Apple's build asks the system after its
// own list refuses - x509_vfy_apple.c, read 2026-12-29 at
// https://github.com/apple-oss-distributions/OpenSSL098/blob/main/src/crypto/x509/x509_vfy_apple.c
const appleAsksTheSystem = "its own list does not close this chain, and the openssl that comes with macOS then asks " +
	"macOS, whose store this program does not read, so what it makes of the chain is undetermined"

// noList is the sentence for an openssl with no list of authorities at all - the
// state of one installed on its own on Windows, and of a container without the
// ca-certificates package.
//
// NOT A REFUSAL, decided by the owner 2026-12-29. Such an openssl does refuse the
// server, and every other server in the same way, so the refusal says nothing
// about this one - and as a refusal it would end every run on that machine with
// the code of a failure, a healthy server's included.
func noList(b build, p places, platform string) string {
	looked := append(append([]string{}, p.files[:min(len(p.files), 1)]...), p.dirs.Paths...)
	where := "SSL_CERT_FILE and SSL_CERT_DIR name no place to look for one"
	if len(looked) > 0 {
		where = "no certificate was found in " + strings.Join(looked, " or ")
	}
	advice := "adding -CAfile and a file of authorities to a command gives it one"
	switch {
	case b.readsWindowsStores(platform):
		advice = "adding -CAstore org.openssl.winstore:// to a command makes it use the stores of Windows"
	case len(p.files) > 1:
		// The bundle of this distribution, which defaults offered and this openssl
		// did not take - one somebody built for a folder of its own.
		advice = "adding -CAfile " + p.files[1] + " to a command makes it use the list of this system"
	case platform == "linux" && len(p.settings) == 0:
		advice = "installing the ca-certificates package puts one on this system"
	}
	return "it has no list of authorities, so it refuses every server, whatever the server sends - " + where + ", and " + advice
}
