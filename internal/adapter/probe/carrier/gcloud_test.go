package carrier

import "testing"

// The files gcloud keeps its settings in on the Linux machine of the tests.
const (
	gcloudSettings = "/home/jdoe/.config/gcloud/configurations/config_default"
	gcloudWork     = "/home/jdoe/.config/gcloud/configurations/config_work"
	gcloudChosen   = "/home/jdoe/.config/gcloud/active_config"
	gcloudOwnFile  = "/usr/lib/google-cloud-sdk/properties"
)

func holding(path, text string) map[string]string { return map[string]string{path: text} }

const (
	listProperty = "[core]\ncustom_ca_certs_file = " + rootPEM + "\n"
	offProperty  = "[auth]\ndisable_ssl_validation = True\n"
	proxyOfOwn   = "[proxy]\ntype = http\naddress = proxy.test\nport = 3128\n"
)

func byList(path, setting string) want {
	return want{answer: trusts, path: path, by: []string{setting}}
}

// gcloudOrder is which setting wins, each measured by S48.
var gcloudOrder = []probeCase{
	{name: "a list in the active configuration", files: holding(gcloudSettings, listProperty),
		want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "a list in a variable", vars: []string{"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=" + rootPEM},
		want: byList(rootPEM, "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE")},
	{name: "a variable of requests wins over that list", files: holding(gcloudSettings, listProperty),
		vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM},
		want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
	{name: "but not when gcloud has a proxy of its own", files: holding(gcloudSettings, listProperty+proxyOfOwn),
		vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM}, want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "a list that is not there stops it, whatever would win",
		files: holding(gcloudSettings, "[core]\ncustom_ca_certs_file = /etc/ssl/gone.pem\n"),
		vars:  []string{"REQUESTS_CA_BUNDLE=" + rootPEM}, want: want{answer: unknown, says: "which is not there, and gcloud"}},
	{name: "a variable holding nothing stops it", files: holding(gcloudSettings, listProperty),
		vars: []string{"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="},
		want: want{answer: unknown, says: "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE is set to nothing, and gcloud stops on it"}},
	{name: "a list over two lines", files: holding(gcloudSettings, "[core]\ncustom_ca_certs_file = /etc\n  /ssl\n"),
		want: want{answer: unknown, says: "is written over more than one line"}},
	{name: "the check switched off", files: holding(gcloudSettings, offProperty), want: want{answer: notAny,
		says: "auth/disable_ssl_validation is True in "}},
	{name: "switched off by a variable", vars: []string{"CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION=1"},
		want: want{answer: notAny, says: "CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION is 1, so gcloud accepts whatever certificate"}},
	{name: "a variable that says no hides the file", files: holding(gcloudSettings, offProperty),
		vars: []string{"CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION=false"}, want: want{answer: refuses, path: gcloudList}},
	{name: "a variable of requests switches it on again", files: holding(gcloudSettings, offProperty),
		vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM},
		want: want{answer: refuses, path: otherPEM, by: []string{"REQUESTS_CA_BUNDLE"}}},
	{name: "a word that is neither true nor false", vars: []string{"CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION=maybe"},
		want: want{answer: unknown, says: "is neither true nor false"}},
	{name: "part of a proxy", files: holding(gcloudSettings, "[proxy]\ntype = http\n"),
		want: want{answer: unknown, says: "name part of a proxy"}},
}

// gcloudFiles is where a property is looked for.
var gcloudFiles = []probeCase{
	{name: "the file beside the installation", files: holding(gcloudOwnFile, listProperty),
		want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "the configuration before that file",
		files: map[string]string{gcloudOwnFile: offProperty, gcloudSettings: "[auth]\ndisable_ssl_validation = no\n"},
		want:  want{answer: refuses, path: gcloudList}},
	{name: "an installation somebody else updates has no such file",
		files: map[string]string{gcloudOwnFile: listProperty, "/usr/lib/google-cloud-sdk/.install/core.manifest": ""},
		want:  want{answer: refuses, path: gcloudList}},
	{name: "the configuration active_config names", files: map[string]string{gcloudChosen: "work", gcloudWork: listProperty},
		want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "the one a variable names", files: map[string]string{gcloudChosen: "default", gcloudWork: listProperty},
		vars: []string{"CLOUDSDK_ACTIVE_CONFIG_NAME=work"}, want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "NONE switches the configurations off", files: holding(gcloudSettings, listProperty),
		vars: []string{"CLOUDSDK_ACTIVE_CONFIG_NAME=NONE"}, want: want{answer: refuses, path: gcloudList}},
	{name: "a name that is a path", vars: []string{"CLOUDSDK_ACTIVE_CONFIG_NAME=../../other"},
		want: want{answer: unknown, says: "does not hold a name gcloud gives a configuration"}},
	{name: "CLOUDSDK_CONFIG moves them all", files: holding("/srv/gcloud/configurations/config_default", listProperty),
		vars: []string{"CLOUDSDK_CONFIG=/srv/gcloud"}, want: byList(rootPEM, "core/custom_ca_certs_file")},
	{name: "a CLOUDSDK_CONFIG that is relative", vars: []string{"CLOUDSDK_CONFIG=gcloud"},
		want: want{answer: unknown, says: "depends on the directory gcloud is started in"}},
	{name: "no home directory", vars: []string{"HOME="},
		want: want{answer: unknown, says: "the directory gcloud reads its settings from is not known here"}},
	{name: "no home directory and a directory named", vars: []string{"HOME=", "CLOUDSDK_CONFIG=/srv/gcloud"},
		want: want{answer: refuses, path: gcloudList}},
	{name: "a configuration that cannot be opened", files: holding(gcloudSettings, listProperty), shut: gcloudSettings,
		want: want{answer: unknown, says: "could not be read by this program"}},
	{name: "an active_config that cannot be opened", files: holding(gcloudChosen, "work"), shut: gcloudChosen,
		want: want{answer: unknown, says: "which names gcloud's active configuration, could not be read"}},
	{name: "a file gcloud stops on", files: holding(gcloudSettings, "[core]\nno value\n"),
		want: want{answer: unknown, says: " holds a line this program does not read, line 2"}},
	{name: "a reference to another value", files: holding(gcloudSettings, "[core]\naccount = %(user)s\n"),
		want: want{answer: unknown, says: "holds a value with a % sign"}},
	{name: "a program beside it that answers in its place", files: holding("/usr/lib/google-cloud-sdk/bin/gocloud", "\x7fELF"),
		vars: []string{"CLOUDSDK_USE_GOCLOUD=1"}, want: want{answer: unknown, says: "another program beside gcloud answers"}},
}

func TestGcloudsSettingsDecideInItsOwnOrder(t *testing.T) {
	b := newBench(t)
	runs(t, b, linuxGcloud(b), gcloudList, gcloudOrder)
	runs(t, b, linuxGcloud(b), gcloudList, gcloudFiles)
	const settings = "C:/Users/jdoe/AppData/Roaming/gcloud/configurations/config_default"
	runs(t, b, windowsGcloud(b), windowsGcList, []probeCase{
		{name: "a list on Windows", files: holding(settings, "[core]\ncustom_ca_certs_file = C:/certs/root.pem\n"),
			want: byList("C:/certs/root.pem", "core/custom_ca_certs_file")},
		{name: "a letter the code page decides", files: holding(settings, "[core]\ncustom_ca_certs_file = C:/\u017c\u00f3\u0142w.pem\n"),
			want: want{answer: unknown, says: "is written with a letter outside ASCII"}},
	})
}
