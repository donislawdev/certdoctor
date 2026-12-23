package carrier

import (
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

const (
	condarc  = "/home/jdoe/.condarc"
	ownRC    = "/opt/conda/.condarc"
	saysRoot = "ssl_verify: " + rootPEM + "\n"
	notATrue = "is neither true, false nor truststore, and it does not name one whole path"
)

// condaOrder is which setting wins, each measured by S48.
var condaOrder = []probeCase{
	{name: "a list in .condarc", files: holding(condarc, saysRoot), want: byList(rootPEM, "ssl_verify")},
	{name: "by the other name of the key", files: holding(condarc, "verify_ssl: "+rootPEM+"\n"),
		want: byList(rootPEM, "verify_ssl")},
	{name: "both names in one file stop it", files: holding(condarc, saysRoot+"verify_ssl: "+rootPEM+"\n"),
		want: want{answer: unknown, says: "sets both ssl_verify and verify_ssl, and conda stops on it"}},
	{name: "a list in the variable", vars: []string{"CONDA_SSL_VERIFY=" + rootPEM}, want: byList(rootPEM, "CONDA_SSL_VERIFY")},
	{name: "the variable wins over the file", files: holding(condarc, saysRoot), vars: []string{"CONDA_SSL_VERIFY=" + otherPEM},
		want: want{answer: refuses, path: otherPEM, by: []string{"CONDA_SSL_VERIFY"}}},
	{name: "a variable marked important", vars: []string{"CONDA_SSL_VERIFY=" + rootPEM + " !important"},
		want: byList(rootPEM, "CONDA_SSL_VERIFY")},
	{name: "a variable of requests wins over a list", files: holding(condarc, saysRoot),
		vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM},
		want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
	{name: "and over false", files: holding(condarc, "ssl_verify: false\n"), vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM},
		want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
	{name: "a list that is not there stops it, whatever would win", files: holding(condarc, "ssl_verify: /etc/ssl/gone.pem\n"),
		vars: []string{"REQUESTS_CA_BUNDLE=" + rootPEM}, want: want{answer: unknown, says: "which is not there, and conda stops"}},
	{name: "a variable filled in", files: holding(condarc, "ssl_verify: $CORP/root.pem\n"), vars: []string{"CORP=/etc/ssl"},
		want: byList(rootPEM, "ssl_verify")},
	{name: "one that is not set stays as it is", files: holding(condarc, "ssl_verify: ${CORP}/root.pem\n"),
		want: want{answer: unknown, says: notATrue}},
	{name: "a ~ is not filled in", files: holding(condarc, "ssl_verify: ~/root.pem\n"),
		want: want{answer: unknown, says: notATrue}},
}

// condaValues are the words Conda reads as true and false, each put to its own
// code by S48.
func condaValues() []probeCase {
	var cases []probeCase
	for text, says := range map[string]string{"false": "ssl_verify is false in ", "No": "ssl_verify is No in ",
		"0": "ssl_verify is 0 in ", "0.0": "ssl_verify is 0.0 in ", "": "ssl_verify is set to nothing in ",
		"null": "ssl_verify is set to nothing in ", "~": "ssl_verify is set to nothing in ", "'off'": "ssl_verify is off in "} {
		cases = append(cases, probeCase{name: "off as " + text, files: holding(condarc, "ssl_verify: "+text+"\n"),
			want: want{answer: notAny, says: says}})
	}
	for _, text := range []string{"true", "Yes", "1", "2.5"} {
		cases = append(cases, probeCase{name: "on as " + text, files: holding(condarc, "ssl_verify: "+text+"\n"),
			want: want{answer: refuses, path: condaList}})
	}
	return append(cases, probeCase{name: "off by an empty variable", vars: []string{"CONDA_SSL_VERIFY="},
		want: want{answer: notAny, says: "CONDA_SSL_VERIFY is set to nothing, so conda accepts"}})
}

// condaPlaces is where Conda looks for the setting, the last place winning.
var condaPlaces = []probeCase{
	{name: "the installation's own file", files: holding(ownRC, saysRoot), want: byList(rootPEM, "ssl_verify")},
	{name: "the account's file after it", files: map[string]string{ownRC: "ssl_verify: false\n", condarc: saysRoot},
		want: byList(rootPEM, "ssl_verify")},
	{name: "a directory of files", files: holding("/home/jdoe/.conda/condarc.d/corp.yml", saysRoot),
		want: byList(rootPEM, "ssl_verify")},
	{name: "the last file of a directory", files: map[string]string{"/etc/conda/condarc.d/10.yml": "ssl_verify: false\n",
		"/etc/conda/condarc.d/20.yaml": saysRoot, "/etc/conda/condarc.d/30.txt": "ssl_verify: false\n"},
		want: byList(rootPEM, "ssl_verify")},
	{name: "a directory that is the same place as another", files: holding("/opt/conda/.condarc", saysRoot),
		vars: []string{"CONDA_PREFIX=/opt/conda"}, want: byList(rootPEM, "ssl_verify")},
	{name: "a file by a name conda passes over", files: holding("/srv/corp.txt", saysRoot), vars: []string{"CONDARC=/srv/corp.txt"},
		want: want{answer: refuses, path: condaList}},
	{name: "the environment that is active", files: holding("/srv/env/condarc", saysRoot), vars: []string{"CONDA_PREFIX=/srv/env"},
		want: byList(rootPEM, "ssl_verify")},
	{name: "XDG_CONFIG_HOME", files: holding("/srv/xdg/conda/.condarc", saysRoot), vars: []string{"XDG_CONFIG_HOME=/srv/xdg"},
		want: byList(rootPEM, "ssl_verify")},
	{name: "the file CONDARC names", files: map[string]string{condarc: "ssl_verify: false\n", "/srv/corp.yml": saysRoot},
		vars: []string{"CONDARC=/srv/corp.yml"}, want: byList(rootPEM, "ssl_verify")},
	{name: "the directory CONDARC names", files: holding("/srv/rc/corp.yml", saysRoot), vars: []string{"CONDARC=/srv/rc"},
		want: byList(rootPEM, "ssl_verify")},
	{name: "a CONDARC under the home directory", files: holding("/home/jdoe/corp.yml", saysRoot),
		vars: []string{"CONDARC=~/corp.yml"}, want: byList(rootPEM, "ssl_verify")},
	{name: "a CONDARC under another account's home", vars: []string{"CONDARC=~bob/corp.yml"},
		want: want{answer: unknown, says: "does not name one whole path, so which settings conda reads"}},
	{name: "a mark that puts a file above the rest", vars: []string{"CONDA_SSL_VERIFY=" + otherPEM},
		files: holding(condarc, "ssl_verify: "+rootPEM+"  #!final\n"),
		want:  want{answer: unknown, says: "is marked #!final and another place sets it too"}},
	{name: "a mark on the only place", files: holding(condarc, "ssl_verify: "+rootPEM+"  #!final\n"),
		want: byList(rootPEM, "ssl_verify")},
	{name: "a file that cannot be opened", files: holding(condarc, saysRoot), shut: condarc,
		want: want{answer: unknown, says: "conda reads its settings from "}},
	{name: "a file this program does not read whole", files: holding(condarc, "\tssl_verify: true\n"),
		want: want{answer: unknown, says: " holds a line this program does not read, line 1"}},
	{name: "a file that does not name the setting", files: holding(condarc, "channels:\n  - conda-forge\n"),
		want: want{answer: refuses, path: condaList}},
	{name: "no home directory", vars: []string{"HOME="}, files: holding(condarc, saysRoot),
		want: want{answer: refuses, path: condaList}},
}

func TestCondasSettingsDecideInItsOwnOrder(t *testing.T) {
	b := newBench(t)
	runs(t, b, linuxConda(b), condaList, condaOrder)
	runs(t, b, linuxConda(b), condaList, condaValues())
	runs(t, b, linuxConda(b), condaList, condaPlaces)
}

// Anaconda's certifi package carries the list itself, where conda-forge's points
// at the one of ca-certificates.
func TestACondaFromAnacondaCarriesItsListInCertifi(t *testing.T) {
	b := newBench(t)
	const own = "/opt/conda/lib/python3.14/site-packages/certifi/cacert.pem"
	w := linuxConda(b).with(map[string]string{condaList: pemOf(b.root)})
	runs(t, b, w, own, []probeCase{{name: "certifi before ca-certificates", want: want{answer: refuses, path: own}}})
}

// WITH truststore THE PLATFORM IS ASKED BESIDE THE LIST, so one of the two is
// enough - measured by S48 on Linux and on Windows.
func TestCondaOnTruststoreAsksThePlatformToo(t *testing.T) {
	b := newBench(t)
	said := []string{"CONDA_SSL_VERIFY=truststore"}
	const opens = "/opt/conda/ssl/cert.pem"
	on := linuxConda(b).set(said...)
	runs(t, b, on, condaList, []probeCase{
		{name: "neither holds the root", want: want{answer: refuses, path: condaList, by: []string{"CONDA_SSL_VERIFY"}}},
		{name: "the root in its own list", own: "root", want: byList(condaList, "CONDA_SSL_VERIFY")},
		{name: "in the file of its OpenSSL", files: holding(opens, pemOf(b.root)), want: byList(condaList, "CONDA_SSL_VERIFY")},
		{name: "in the file SSL_CERT_FILE names", vars: []string{"SSL_CERT_FILE=" + rootPEM},
			want: byList(condaList, "CONDA_SSL_VERIFY")},
		{name: "in the file a variable of requests names", vars: []string{"REQUESTS_CA_BUNDLE=" + rootPEM},
			want: want{answer: trusts, path: rootPEM, by: []string{"CONDA_SSL_VERIFY", "REQUESTS_CA_BUNDLE"}}},
		{name: "it holds no certificate to the strict rules", own: "root", loose: true, want: want{answer: trusts}},
		{name: "a directory not followed, and no trust without it", vars: []string{"SSL_CERT_DIR=/etc/ssl/certs"},
			want: want{answer: unknown, says: "SSL_CERT_DIR adds a directory"}},
		{name: "a directory not followed, and trust without it", own: "root", vars: []string{"SSL_CERT_DIR=/etc/ssl/certs"},
			want: want{answer: trusts}},
		{name: "a relative SSL_CERT_FILE", vars: []string{"SSL_CERT_FILE=root.pem"},
			want: want{answer: unknown, says: "depends on the directory conda is started in"}},
		{name: "an installation without that file", files: holding(opens, ""),
			want: want{answer: unknown, says: "which conda's OpenSSL loads, is not there"}},
		{name: "one that cannot be opened", shut: opens, want: want{answer: unknown, says: "conda's OpenSSL loads "}},
		{name: "its own list cannot be read to the end", stuck: condaList,
			want: want{answer: unknown, says: "conda reads "}},
	})
	mac := on
	mac.platform = "darwin"
	runs(t, b, mac, condaList, []probeCase{
		{name: "on macOS", own: "root", want: want{answer: unknown, says: "ask macOS through truststore"}}})
	runs(t, b, windowsConda(b).set(said...), windowsCdList, []probeCase{
		{name: "on Windows, the root in its own list", own: "root", want: byList(windowsCdList, "CONDA_SSL_VERIFY")},
		{name: "on Windows, without it", want: want{answer: unknown, says: "conda then takes the answer of Windows"}},
		{name: "on Windows, SSL_CERT_FILE", vars: []string{"SSL_CERT_FILE=C:/certs/root.pem"},
			want: want{answer: unknown, says: "conda then takes the answer of Windows"}},
		{name: "on Windows, a list with nothing to end a chain", own: "junk",
			want: want{answer: unknown, says: "conda then takes the answer of Windows"}},
	})
}

// A row on truststore says so in its variant, because the setting in SelectedBy
// names no file, and on Windows it points at the store that decides.
func TestARowOnTruststoreSaysWhereItsAnswerIs(t *testing.T) {
	b := newBench(t)
	for _, c := range []struct {
		on  world
		ref *report.StoreRef
	}{
		{linuxConda(b), nil},
		{windowsConda(b), &report.StoreRef{Runtime: report.RuntimeSystemStore, Instance: report.InstanceCurrentUser}},
	} {
		w := c.on.set("CONDA_SSL_VERIFY=truststore")
		w.chain = [][]byte{b.leaf, b.inter}
		row := w.row(t)
		if row.Variant != report.CondaTruststore {
			t.Errorf("on %s the variant is %q", c.on.platform, row.Variant)
		}
		if (row.DefersTo == nil) != (c.ref == nil) || c.ref != nil && *row.DefersTo != *c.ref {
			t.Errorf("on %s the row defers to %+v, want %+v", c.on.platform, row.DefersTo, c.ref)
		}
	}
}

// Windows fills in %NAME% too, and Conda looks in ProgramData there.
func TestCondasSettingsOnWindows(t *testing.T) {
	b := newBench(t)
	runs(t, b, windowsConda(b), windowsCdList, []probeCase{
		{name: "a variable in per cent signs", vars: []string{"CORP=C:/certs"},
			files: holding("C:/ProgramData/conda/.condarc", "ssl_verify: '%CORP%/root.pem'\n"),
			want:  byList("C:/certs/root.pem", "ssl_verify")},
		{name: "the account's file", files: holding("C:/Users/jdoe/.condarc", "ssl_verify: false\n"),
			want: want{answer: notAny, says: "ssl_verify is false in "}},
	})
}
