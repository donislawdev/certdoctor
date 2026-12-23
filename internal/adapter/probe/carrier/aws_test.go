package carrier

import "testing"

const (
	awsSettings = "/home/jdoe/.aws/config"
	awsKeys     = "/home/jdoe/.aws/credentials"
	inDefault   = "[default]\nca_bundle = " + rootPEM + "\n"
	inWork      = "[profile work]\nregion = eu-west-1\nca_bundle = " + rootPEM + "\n"
)

// awsCases follow the AWS CLI 2.44.7, each measured by S48 where it says so.
var awsCases = []probeCase{
	{name: "nothing set (S48)", want: want{answer: refuses, path: awsOwnList}},
	{name: "the root in its own list (S48)", own: "root", want: want{answer: trusts, path: awsOwnList}},
	{name: "an intermediate alone ends no chain (S48)", own: "inter", want: want{answer: refuses, path: awsOwnList}},
	{name: "no strict rule (S48)", own: "root", loose: true, want: want{answer: trusts, path: awsOwnList}},
	{name: "AWS_CA_BUNDLE (S48)", vars: []string{"AWS_CA_BUNDLE=" + rootPEM}, want: byList(rootPEM, "AWS_CA_BUNDLE")},
	{name: "REQUESTS_CA_BUNDLE (S48)", vars: []string{"REQUESTS_CA_BUNDLE=" + rootPEM},
		want: byList(rootPEM, "REQUESTS_CA_BUNDLE")},
	{name: "CURL_CA_BUNDLE means nothing to it (S48)", vars: []string{"CURL_CA_BUNDLE=" + rootPEM},
		want: want{answer: refuses, path: awsOwnList}},
	{name: "AWS_CA_BUNDLE wins over the profile (S48)", files: holding(awsSettings, inDefault),
		vars: []string{"AWS_CA_BUNDLE=" + otherPEM}, want: want{answer: refuses, path: otherPEM, by: []string{"AWS_CA_BUNDLE"}}},
	{name: "the profile wins over REQUESTS_CA_BUNDLE (S48)", files: holding(awsSettings, inDefault),
		vars: []string{"REQUESTS_CA_BUNDLE=" + otherPEM}, want: byList(rootPEM, "ca_bundle")},
	{name: "an empty variable stops it (S48)", own: "root", vars: []string{"AWS_CA_BUNDLE="},
		want: want{answer: unknown, says: "AWS_CA_BUNDLE is set to nothing, and the AWS CLI stops on it"}},
	{name: "a file that is not there (S48)", vars: []string{"AWS_CA_BUNDLE=/etc/ssl/gone.pem"},
		want: want{answer: unknown, says: "which is not there, and the AWS CLI stops on it"}},
	{name: "a profile that is not the one in use (S48)", files: holding(awsSettings, inWork),
		want: want{answer: refuses, path: awsOwnList}},
	{name: "the profile AWS_PROFILE names (S48)", files: holding(awsSettings, inWork), vars: []string{"AWS_PROFILE=work"},
		want: byList(rootPEM, "ca_bundle")},
	{name: "the one AWS_DEFAULT_PROFILE names (S48)", files: holding(awsSettings, inWork),
		vars: []string{"AWS_DEFAULT_PROFILE=work"}, want: byList(rootPEM, "ca_bundle")},
	{name: "a profile without the key", files: holding(awsSettings, "[default]\nregion = eu-west-1\n"),
		want: want{answer: refuses, path: awsOwnList}},
	{name: "the file AWS_CONFIG_FILE names (S48)", files: holding("/srv/aws", inDefault), vars: []string{"AWS_CONFIG_FILE=/srv/aws"},
		want: byList(rootPEM, "ca_bundle")},
	{name: "that file with a variable and a ~ in its name", files: holding("/home/jdoe/corp/aws", inDefault),
		vars: []string{"CORP=corp", "AWS_CONFIG_FILE=~/$CORP/aws"}, want: byList(rootPEM, "ca_bundle")},
	{name: "a relative AWS_CONFIG_FILE", vars: []string{"AWS_CONFIG_FILE=aws"},
		want: want{answer: unknown, says: "AWS_CONFIG_FILE is \"aws\", which does not name one whole path"}},
	{name: "a ~ in the key is not filled in (S48)", files: holding(awsSettings, "[default]\nca_bundle = ~/root.pem\n"),
		want: want{answer: unknown, says: `names "~/root.pem", which depends on the directory the AWS CLI is started in`}},
	{name: "a key with nothing after it", files: holding(awsSettings, "[default]\nca_bundle =\n"),
		want: want{answer: unknown, says: "ca_bundle in "}},
	{name: "a key over two lines", files: holding(awsSettings, "[default]\nca_bundle = /etc\n  /ssl\n"),
		want: want{answer: unknown, says: "is written over more than one line"}},
	{name: "a profile nobody wrote (S48)", vars: []string{"AWS_PROFILE=gone"},
		want: want{answer: unknown, says: "AWS_PROFILE names a profile that is not in "}},
	{name: "a profile that may be in the file with the keys (S48)", files: holding(awsKeys, "[gone]\n"),
		vars: []string{"AWS_PROFILE=gone"}, want: want{answer: refuses, path: awsOwnList}},
	{name: "a file with the keys that cannot be placed", vars: []string{"AWS_PROFILE=gone", "AWS_SHARED_CREDENTIALS_FILE=keys"},
		want: want{answer: refuses, path: awsOwnList}},
	{name: "no home directory", vars: []string{"HOME="},
		want: want{answer: unknown, says: "the home directory the AWS CLI reads its settings from is not known here"}},
	{name: "a file that cannot be opened", files: holding(awsSettings, inDefault), shut: awsSettings,
		want: want{answer: unknown, says: "the AWS CLI reads its settings from "}},
	{name: "a file the AWS CLI stops on", files: holding(awsSettings, "ca_bundle = x\n"),
		want: want{answer: unknown, says: " holds a line this program does not read, line 1"}},
	{name: "names in quotes", files: holding(awsSettings, "[profile \"two words\"]\nca_bundle = "+rootPEM+"\n[profile 'b']\nx = 1\n"),
		vars: []string{"AWS_PROFILE=two words"}, want: byList(rootPEM, "ca_bundle")},
	{name: "one profile under two spellings", files: holding(awsSettings, inWork+"[profile 'work']\nx = 1\n"),
		vars: []string{"AWS_PROFILE=work"}, want: want{answer: unknown, says: "holds the profile in use twice"}},
	{name: "a name in a form not read", files: holding(awsSettings, "[profile a\\ b]\nx = 1\n[sso-session x]\ny = 1\n"),
		vars: []string{"AWS_PROFILE=a b"}, want: want{answer: unknown, says: "names a profile in a form this program does not read"}},
}

func TestTheAWSCLIReadsTheListItIsGiven(t *testing.T) {
	b := newBench(t)
	runs(t, b, linuxAWS(b), awsOwnList, awsCases)
	runs(t, b, windowsAWS(b), windowsAwList, []probeCase{
		{name: "a letter the code page decides", files: holding("C:/Users/jdoe/.aws/config", "[default]\nca_bundle = C:/\u017c\u00f3\u0142w.pem\n"),
			want: want{answer: unknown, says: "is written with a letter outside ASCII"}},
	})
}

// THE FILE WITH THE KEYS IS NEVER OPENED, whatever it could decide.
func TestTheAWSCredentialsFileIsNeverOpened(t *testing.T) {
	b := newBench(t)
	w := linuxAWS(b).with(map[string]string{awsSettings: inWork, awsKeys: "[default]\naws_secret_access_key = x\n"}).
		set("AWS_PROFILE=default")
	w.chain = [][]byte{b.leaf, b.inter}
	opened := map[string]bool{}
	recorded := recording{world: w, opened: opened}
	recorded.rows(t)
	if !opened[awsSettings] {
		t.Fatalf("the settings were not opened, so this test watches nothing: %v", opened)
	}
	if opened[awsKeys] {
		t.Error("the file with the secret keys was opened")
	}
}
