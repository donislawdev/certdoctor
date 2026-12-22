package systemstore

import (
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/donislawdev/certdoctor/internal/adapter/probe"
)

// This file is the form in which a distribution hands its files over: the two
// fixed scripts that write it, and the reader that takes it apart.
//
// ONE PROCESS FOR ALL THE FILES, because each start of wsl.exe costs a fifth of a
// second and a directory holds a hundred of them. The scripts are constants of
// this program: nothing from the machine is put into them, and a distribution's
// name travels as an argument of its own. They only read. Measured with probe
// S46, 2026-12-22: quotes, dollars, percent signs, line breaks and a letter
// outside ASCII all arrive in the distribution as they were written, and
// busybox runs the same script.
//
// THE FORM IS A LINE AND THEN BYTES:
//
//	= <length> <path>   a file, or the certificates of a whole directory, followed
//	                    by that many bytes and a line break
//	! <path>            a file or a directory that is there and cannot be read
//	d <path>            a directory that is there
//	k <path>            the folder this distribution rebuilds its bundle from
//
// THE LENGTH COMES FIRST, so nothing inside a file can be taken for a line of
// this form, whatever the file holds.

// sourceFolders are the folders distributions rebuild their bundle from, which
// is where a copy of a certificate has to stand to survive a rebuild.
//
// SOURCES, inviolable rule 18, read 2026-12-22:
//   - Arch, the second: update-ca-trust(8) at
//     https://man.archlinux.org/man/update-ca-trust.8.en - the same tool as in
//     Fedora and Red Hat, which keep it in the first
//   - openSUSE, the third: update-ca-certificates(8) at
//     https://github.com/openSUSE/ca-certificates/blob/master/update-ca-certificates.8
//   - Debian and Ubuntu, the last: update-ca-certificates(8) at
//     https://manpages.debian.org/trixie/ca-certificates/update-ca-certificates.8.en.html
//   - one certificate to a file, named *.crt
//
// MEASURED with S46 the same day in Ubuntu 26.04, Fedora 44 and Arch: a copy left
// in the folder was in the bundle after a rebuild, and a certificate appended to
// the bundle alone was gone. openSUSE was not measured.
var sourceFolders = []string{
	"/etc/pki/ca-trust/source/anchors",
	"/etc/ca-certificates/trust-source/anchors",
	"/etc/pki/trust/anchors",
	"/usr/local/share/ca-certificates",
}

// readBundle hands over the first bundle on Go's list and names the folder the
// distribution rebuilds it from. A file nobody may read has neither a length nor
// bytes, and is said to be there.
const readBundle = `for f in @bundles; do
  [ -e "$f" ] || continue
  if [ -r "$f" ]; then printf '= %s %s\n' "$(wc -c < "$f" | tr -d ' ')" "$f"; cat "$f"; printf '\n'
  else printf '! %s\n' "$f"; fi
  break
done
for d in @folders; do
  if [ -d "$d" ]; then printf 'k %s\n' "$d"; break; fi
done
`

// readDirectories hands over the certificates Go reads from its directories,
// each directory as one text.
//
// THE CERTIFICATES AND NOT THE FILES. Go adds only the blocks that begin
// "BEGIN CERTIFICATE" to a pool, and a directory holds much else: whole, the
// three files of /etc/ssl/certs in Fedora 44 were 1,055,741 bytes, over the
// megabyte this program reads from one program, and every refusal there ended in
// "holds more than this program reads". Two of the three were the bundle again
// and the third holds no block Go reads - measured 2026-12-22.
//
// THE BUNDLE IS PASSED OVER UNDER EVERY NAME IT HAS THERE, because it has been
// read already. Another file with two names in the directory comes twice, which
// changes no verdict and costs less than asking each of a hundred links where it
// leads: one sed for the directory took 0.2 seconds where a program for each
// file had taken 2 to 3. The most measured this way were 536,018 bytes, in Arch.
//
// "-ef" says two paths are one file. dash, bash and busybox have it, and the
// 2024 edition of POSIX does -
// https://pubs.opengroup.org/onlinepubs/9799919799/utilities/test.html
const readDirectories = `for b in @bundles; do [ -e "$b" ] && break; done
for d in @directories; do
  [ -d "$d" ] || continue
  if [ ! -r "$d" ]; then printf '! %s\n' "$d"; continue; fi
  printf 'd %s\n' "$d"
  set --
  for f in "$d"/* "$d"/.[!.]*; do
    if [ ! -f "$f" ] || [ "$f" -ef "$b" ]; then continue; fi
    if [ -r "$f" ]; then set -- "$@" "$f"; else printf '! %s\n' "$f"; fi
  done
  [ $# -gt 0 ] || continue
  if text=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$@")
  then printf '= %s %s\n%s\n' "$(printf '%s' "$text" | wc -c | tr -d ' ')" "$d" "$text"
  else printf '! %s\n' "$d"; fi
done
`

// THE LISTS ARE THE ONES THE LINUX PROBE READS, put in rather than written again,
// so the two can never disagree about what a distribution's store is.
var (
	bundleScript    = withPaths(readBundle, probe.LinuxBundles, probe.LinuxCADirectories.Paths, sourceFolders)
	directoryScript = withPaths(readDirectories, probe.LinuxBundles, probe.LinuxCADirectories.Paths, sourceFolders)
)

// withPaths puts the three lists into a script. Their paths are written in this
// program and hold nothing a shell would read as anything but a path.
func withPaths(script string, bundles, directories, folders []string) string {
	return strings.NewReplacer("@bundles", strings.Join(bundles, " "), "@directories", strings.Join(directories, " "),
		"@folders", strings.Join(folders, " ")).Replace(script)
}

// handedOver is one script's answer, taken apart.
type handedOver struct {
	files map[string]string
	// order is the order the files came in, which is the order they are read in.
	order      []string
	unreadable []string
	present    []string
	folder     string
}

// takeApart reads the form the scripts write. Anything else is refused whole,
// because a store read in part would be reported as one missing certificates.
func takeApart(answer string) (handedOver, error) {
	h := handedOver{files: map[string]string{}}
	for answer != "" {
		line, rest, whole := strings.Cut(answer, "\n")
		kind, said, spaced := strings.Cut(line, " ")
		if !whole || !spaced || said == "" {
			return handedOver{}, errUnexpected
		}
		switch kind {
		case "=":
			path, content, after, ok := fileIn(said, rest)
			if !ok {
				return handedOver{}, errUnexpected
			}
			h.files[path] = content
			h.order = append(h.order, path)
			rest = after
		case "!":
			h.unreadable = append(h.unreadable, said)
		case "d":
			h.present = append(h.present, said)
		case "k":
			h.folder = said
		default:
			return handedOver{}, errUnexpected
		}
		answer = rest
	}
	return h, nil
}

// fileIn cuts one file out of what follows its line: as many bytes as the line
// said, and the line break after them.
func fileIn(said, rest string) (path, content, after string, ok bool) {
	length, path, spaced := strings.Cut(said, " ")
	size, err := strconv.Atoi(length)
	if !spaced || path == "" || err != nil || size < 0 || size >= len(rest) || rest[size] != '\n' {
		return "", "", "", false
	}
	return path, rest[:size], rest[size+1:], true
}

// open hands over one file the way the file port does: its bytes, or that it
// may not be read, or that it is not there.
func (h handedOver) open(path string) (io.ReadCloser, error) {
	if content, found := h.files[path]; found {
		return io.NopCloser(strings.NewReader(content)), nil
	}
	if slices.Contains(h.unreadable, path) {
		return nil, fs.ErrPermission
	}
	return nil, fs.ErrNotExist
}

// in lists what there is to read of one directory, the way the listing port does:
// its certificates under the directory's own path, and each file nobody may read.
func (h handedOver) in(directory string) ([]string, error) {
	switch {
	case slices.Contains(h.unreadable, directory):
		return nil, fs.ErrPermission
	case !slices.Contains(h.present, directory):
		return nil, fs.ErrNotExist
	}
	var names []string
	for _, path := range slices.Concat(h.order, h.unreadable) {
		if path == directory || strings.HasPrefix(path, directory+"/") {
			names = append(names, path)
		}
	}
	return names, nil
}
