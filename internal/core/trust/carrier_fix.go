package trust

import (
	"fmt"
	"slices"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// carrierCaveat is what undoes the command given to one of the programs that
// carry a Python of their own. The command adds the certificate to the file the
// program reads its list from - ADR183, decided by the owner 2026-12-23, and
// measured with probe S48: a root in that file was trusted by every one of them.
//
// THE FILE IS THE PROGRAM'S OWN LIST UNLESS A SETTING NAMES ANOTHER, and the
// owner chose the append there too, with its price said: an update writes the
// list again. The way around that price, REQUESTS_CA_BUNDLE, was turned down. It
// replaces the list of every program built on requests rather than adding to
// one, so somebody would have to fill the file with every root all of them need.
func carrierCaveat(store report.TrustStore) string {
	caveat := namedFileCaveat(store.Runtime)
	if onItsOwnList(store) {
		caveat = fmt.Sprintf("this is the list %s carries itself, so updating %s, or the package the list came in, writes "+
			"it again without the certificate, and then the command has to be run once more", store.Runtime, store.Runtime)
	}
	if store.Runtime == report.RuntimeAWSCLI && !slices.Contains(store.SelectedBy, awsFirst) {
		caveat += ", and a ca_bundle in the AWS credentials file, which this program never opens because it holds secret " +
			"keys, would be used in place of this file"
	}
	return caveat
}

// awsFirst is the one variable that wins over a ca_bundle in the AWS credentials
// file, which the AWS CLI lays over the profile - measured by S48.
const awsFirst = "AWS_CA_BUNDLE"

// onItsOwnList says no setting named the file: PATH alone chose the row, or
// Conda's ssl_verify chose truststore, which names no file.
func onItsOwnList(store report.TrustStore) bool {
	settings := len(store.SelectedBy) - 1
	if store.Variant == report.CondaTruststore {
		settings--
	}
	return settings <= 0
}

// namedFileCaveat is what a command says about a file a setting names: when it
// is read, and that somebody else may keep it.
func namedFileCaveat(runtime string) string {
	return fmt.Sprintf("%s reads this file each time it starts, so %s commands started afterwards trust the "+
		"certificate, and whatever maintains the file - a script, an installer - may write it again without it",
		runtime, runtime)
}
