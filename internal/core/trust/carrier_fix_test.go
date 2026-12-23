package trust

import (
	"strings"
	"testing"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

// The rows the carrier probe writes for the programs that bring a Python of
// their own - ADR183.

const (
	rewritten   = "writes it again without the certificate, and then the command has to be run once more"
	readAtStart = "reads this file each time it starts"
	secretKeys  = "a ca_bundle in the AWS credentials file, which this program never opens"
)

// aCarrier is one of them on a file, chosen by PATH and then by these settings.
func aCarrier(t *testing.T, runtime, variant string, settings ...string) report.TrustStore {
	t.Helper()
	s := aRefusedStore(runtime, `C:\Tools\`+runtime+`.cmd`, `C:\Tools\certifi\cacert.pem`)
	s.Variant = variant
	s.SelectedBy = append([]string{"PATH"}, settings...)
	return checked(t, s)
}

// THE COMMAND ADDS TO THE FILE THE PROGRAM READS AND SAYS WHAT UNDOES IT - an
// update of the program when the list is its own, and whoever keeps the file
// when a setting names it. A program told the wrong one would go on failing
// after the person did everything the report said.
func TestACarrierIsToldWhatWouldUndoTheCommand(t *testing.T) {
	for _, c := range []struct {
		name           string
		store          report.TrustStore
		says, saysNone string
	}{
		{"the Azure CLI on its own list", aCarrier(t, report.RuntimeAzureCLI, ""), rewritten, readAtStart},
		{"gcloud on its own list", aCarrier(t, report.RuntimeGcloud, ""), rewritten, readAtStart},
		{"conda on its own list", aCarrier(t, report.RuntimeConda, ""), rewritten, readAtStart},
		{"gcloud on a list a setting names", aCarrier(t, report.RuntimeGcloud, "", "core/custom_ca_certs_file"), readAtStart, rewritten},
		{"the Azure CLI on one a variable names", aCarrier(t, report.RuntimeAzureCLI, "", "REQUESTS_CA_BUNDLE"), readAtStart, rewritten},
		{"conda on truststore, which names no file", aCarrier(t, report.RuntimeConda, report.CondaTruststore, "ssl_verify"), rewritten, readAtStart},
		{"conda on truststore and a file", aCarrier(t, report.RuntimeConda, report.CondaTruststore, "ssl_verify", "REQUESTS_CA_BUNDLE"),
			readAtStart, rewritten},
		{"the AWS CLI on its own list", aCarrier(t, report.RuntimeAWSCLI, ""), secretKeys, readAtStart},
		{"the AWS CLI on its profile's list", aCarrier(t, report.RuntimeAWSCLI, "", "ca_bundle"), secretKeys, rewritten},
		{"the AWS CLI on the list that wins over the profile", aCarrier(t, report.RuntimeAWSCLI, "", "AWS_CA_BUNDLE"), readAtStart, secretKeys},
	} {
		t.Run(c.name, func(t *testing.T) {
			fix, withheld := fixFor(c.store, true, false, aMachine())
			if fix == nil {
				t.Fatalf("no command: %q", withheld)
			}
			if !strings.Contains(fix.Command, `copy /b "`+c.store.StorePath+`"+`) {
				t.Errorf("the command %q does not add to %s", fix.Command, c.store.StorePath)
			}
			if !strings.Contains(fix.Caveat, c.says) || strings.Contains(fix.Caveat, c.saysNone) {
				t.Errorf("the caveat %q should say %q and not %q", fix.Caveat, c.says, c.saysNone)
			}
		})
	}
}

// A FILE ENDING IN THE MIDDLE OF A LINE GETS NO COMMAND: what is added would run
// into its last certificate, and the program would lose that one too.
func TestACarriersFileEndingMidLineGetsNoCommand(t *testing.T) {
	store := aCarrier(t, report.RuntimeAzureCLI, "")
	store.FileEnd = report.FileEndMidLine
	if fix, withheld := fixFor(store, true, false, aMachine()); fix != nil || withheld == "" {
		t.Errorf("got the command %+v and the sentence %q, want only a sentence", fix, withheld)
	}
}
