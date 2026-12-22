package systemstore

import (
	"bytes"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/adapter/file"
	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// The two scripts, run by a real sh over real files - ADR179. The other tests
// hand the probe an answer somebody wrote, so none of them would notice a script
// that hands over the wrong files. Only on Linux, because a distribution is one.

// storeOnDisk is a distribution's store in a temporary directory, with what the
// measured ones hold: links to the bundle under two names, a hashed link beside
// its file, a link out of the directory, one leading nowhere, a file in a form Go
// does not read, one without a line break at its end, a hidden one, a folder.
type storeOnDisk struct {
	bundle, directory, second, folder string
	big                               int
}

func aStoreOnDisk(t *testing.T) storeOnDisk {
	t.Helper()
	root := t.TempDir()
	s := storeOnDisk{
		directory: filepath.Join(root, "certs"), second: filepath.Join(root, "second"),
		folder: filepath.Join(root, "anchors"), bundle: filepath.Join(root, "certs", "ca-certificates.crt"),
	}
	extracted := filepath.Join(root, "extracted")
	for _, d := range []string{s.directory, s.second, s.folder, extracted, filepath.Join(s.directory, "java")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	public := pemOf(anAuthority(t, "public").certificate)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: bytes.Repeat([]byte("x"), 2<<20)})
	s.big = len(trusted)
	for path, content := range map[string][]byte{
		filepath.Join(extracted, "bundle.pem"):       public,
		filepath.Join(extracted, "outside.pem"):      pemOf(anAuthority(t, "outside").certificate),
		filepath.Join(s.directory, "trusted.crt"):    trusted,
		filepath.Join(s.directory, "a company.pem"):  bytes.TrimSpace(pemOf(anAuthority(t, "company").certificate)),
		filepath.Join(s.directory, "b.pem"):          append([]byte("# a comment = 12 x\n"), pemOf(anAuthority(t, "b").certificate)...),
		filepath.Join(s.directory, ".hidden.pem"):    pemOf(anAuthority(t, "hidden").certificate),
		filepath.Join(s.directory, "java", "in.pem"): pemOf(anAuthority(t, "too deep").certificate),
	} {
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		s.bundle: filepath.Join(extracted, "bundle.pem"),
		filepath.Join(s.directory, "ca-bundle.crt"): filepath.Join(extracted, "bundle.pem"),
		filepath.Join(s.directory, "1a2b3c4d.0"):    "b.pem",
		filepath.Join(s.directory, "5e6f7a8b.0"):    filepath.Join(extracted, "outside.pem"),
		filepath.Join(s.directory, "gone.pem"):      filepath.Join(extracted, "gone.pem"),
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// ranBySh runs one script over the store and takes its answer apart.
func (s storeOnDisk) ranBySh(t *testing.T, script string) (handedOver, int) {
	t.Helper()
	missing := filepath.Join(s.directory, "missing")
	filled := withPaths(script, []string{missing, s.bundle}, []string{s.directory, missing, s.second}, []string{missing, s.folder})
	out, err := exec.Command("/bin/sh", "-c", filled).Output()
	if err != nil {
		t.Fatalf("sh ended with %v", err)
	}
	found, err := takeApart(string(out))
	if err != nil {
		t.Fatalf("the answer was refused: %v", err)
	}
	return found, len(out)
}

// certificatesIn are the blocks Go adds to a pool, each once.
func certificatesIn(text []byte) map[string]bool {
	found := map[string]bool{}
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return found
		}
		if block.Type == "CERTIFICATE" && len(block.Headers) == 0 {
			found[string(block.Bytes)] = true
		}
	}
}

// THE SAME CERTIFICATES AS THE LINUX PROBE READS, in an answer that fits. In
// Fedora 44 the first form of this script handed over whole files, more than
// this program reads from one program, so no refusal there was ever proven.
func TestTheScriptsHandOverWhatTheLinuxProbeReads(t *testing.T) {
	s := aStoreOnDisk(t)
	source, _ := file.Live()
	dirs := probe.LinuxCADirectories
	dirs.Paths = []string{s.directory, filepath.Join(s.directory, "missing"), s.second}
	native, _, err := probe.DirectoryAnchors(source, file.LiveFiles(), dirs)
	if err != nil {
		t.Fatalf("the Linux probe's own reading failed: %v", err)
	}
	want := certificatesIn(native)
	if len(want) != 5 {
		t.Fatalf("the Linux probe read %d certificates, want the five of this store", len(want))
	}

	first, _ := s.ranBySh(t, readBundle)
	if len(first.order) != 1 || first.order[0] != s.bundle || first.folder != s.folder {
		t.Fatalf("the first script handed over %q and the folder %q", first.order, first.folder)
	}
	// What the answer is compared with leaves nothing out, so a script that does
	// not list hidden files - which Go reads - has to be told from the right one.
	narrower := strings.Replace(readDirectories, ` "$d"/.[!.]*`, "", 1)
	for script, same := range map[string]bool{readDirectories: true, narrower: false} {
		beside, size := s.ranBySh(t, script)
		handed, _, err := probe.DirectoryAnchors(beside.open, beside.in, dirs)
		if err != nil {
			t.Fatalf("its answer could not be read: %v", err)
		}
		got := certificatesIn(append([]byte(first.files[s.bundle]+"\n"), handed...))
		missing := 0
		for certificate := range want {
			if !got[certificate] {
				missing++
			}
		}
		if (missing == 0 && len(got) == len(want)) != same {
			t.Errorf("%d certificates handed over and %d of the Linux probe's missing, want the same ones: %v", len(got), missing, same)
		}
		if size > probe.OutputLimit || size > s.big {
			t.Errorf("the answer is %d bytes, more than is read from one program (%d)", size, probe.OutputLimit)
		}
	}
}
