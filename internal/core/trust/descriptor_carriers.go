package trust

import "github.com/donislawdev/certdoctor/internal/core/report"

// carrierDescriptors are the command line programs that carry a Python and a list
// of their own - ADR183. One probe writes all four, by the way each of them is
// installed and set, and starts none of them.
var carrierDescriptors = []Descriptor{
	{
		// Microsoft's page is the one on working behind a proxy -
		// https://learn.microsoft.com/cli/azure/use-azure-cli-successfully-troubleshooting#work-behind-a-proxy
		ID:      report.RuntimeAzureCLI,
		Runtime: report.RuntimeAzureCLI,
		TrustSource: "the list each Azure CLI carries in the certifi package beside its Python, or the file " +
			"REQUESTS_CA_BUNDLE or else CURL_CA_BUNDLE names, which takes its place, and no list at all when " +
			"AZURE_CLI_DISABLE_CONNECTION_VERIFICATION is set to anything; the platform's store is never asked, and " +
			"from Python 3.13 on every certificate on the list ends a chain and OpenSSL's strict rules apply",
		Source: Measured,
		Evidence: "Measured 2026-12-23 with probe S48, about twenty cases each with a request over loopback as the signal: " +
			"Azure CLI 2.94.1 in Microsoft's image on Python 3.12, from Microsoft's package for Debian on its own Python " +
			"3.14, and from Microsoft's archive on Windows Server 2025. REQUESTS_CA_BUNDLE won over CURL_CA_BUNDLE, a file " +
			"it named that was not there stopped the program, SSL_CERT_FILE and the platform's store changed nothing, and " +
			"the variable that switches the check off did so at 0 too and won over both. An intermediate alone in the list " +
			"was enough on 3.14 and not on 3.12, and a server whose certificate names no authority key was refused on 3.14 " +
			"and trusted on 3.12. Read beside it in azure-cli-core 2.94.1, util.py, in requests 2.34.2, sessions.py and " +
			"adapters.py, and in urllib3 2.8.0, util/ssl_.py. No az is run: which installation a launcher on PATH starts is " +
			"read from the launcher, in the three forms Microsoft writes, and one from pip or Homebrew is unknown.",
		FixSource: Measured,
		FixEvidence: "Measured 2026-12-23 with probe S48: a root appended to the list the program carries, and one in the " +
			"file REQUESTS_CA_BUNDLE named, was trusted by all three installations, so the command appends the certificate " +
			"to the file the row judged. Microsoft names the same file for the same purpose in its page on the Azure CLI " +
			"behind a proxy, read 2026-12-23.",
	},
	{
		ID:      report.RuntimeGcloud,
		Runtime: report.RuntimeGcloud,
		AskedBy: report.RuntimeAzureCLI,
		TrustSource: "the list each Google Cloud CLI carries under lib/third_party, or the file REQUESTS_CA_BUNDLE, " +
			"CURL_CA_BUNDLE or the property core/custom_ca_certs_file names, in that order, which takes its place, and no " +
			"list at all when auth/disable_ssl_validation is true and neither variable is set; properties are read from " +
			"the CLOUDSDK_ variables, the active configuration and the installation's own file, and the platform's store " +
			"is never asked",
		Source: Measured,
		Evidence: "Measured 2026-12-23 with probe S48, thirty-three cases with a request over loopback as the signal: Google " +
			"Cloud SDK 596.0.1 with its own Python 3.14 in Google's image, and thirty-two of the cases from Google's " +
			"archive on Windows Server 2025. The variables of requests won over both properties, unless the properties named " +
			"a proxy of gcloud's own, which made it read no variable of requests. A custom_ca_certs_file that is not there, " +
			"or a variable for it set to nothing, stopped it whatever would have won. A variable won over the active " +
			"configuration, and that over the installation's file. SSL_CERT_FILE and the platform's store changed nothing. " +
			"Read beside it in the same release, lib/googlecloudsdk/core - requests.py, http_proxy.py, properties and " +
			"configurations. No gcloud is run. An installation on a Python other than its own is judged by both rules " +
			"urllib3 has, and one whose two answers differ is unknown.",
		FixSource: Measured,
		FixEvidence: "Measured 2026-12-23 with probe S48: a root appended to the list gcloud carries, and one in the file a " +
			"variable or core/custom_ca_certs_file named, was trusted on Linux and on Windows, so the command appends the " +
			"certificate to the file the row judged.",
	},
	{
		ID:      report.RuntimeConda,
		Runtime: report.RuntimeConda,
		AskedBy: report.RuntimeAzureCLI,
		TrustSource: "the list each Conda installation keeps - cacert.pem of its ca-certificates package, or of certifi in " +
			"one from Anaconda - or the file REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE or ssl_verify names, in that order, which " +
			"takes its place, and no list at all when ssl_verify is false and neither variable is set; with ssl_verify set " +
			"to truststore the platform is asked too, beside the list",
		Source: Measured,
		Evidence: "Measured 2026-12-23 with probe S48, forty-one cases with a request over loopback as the signal: conda " +
			"26.9.4 from conda-forge and 26.7.1 from Anaconda in their own images, and thirty-nine of the cases with conda " +
			"26.11.0 on Windows Server 2025, each on Python 3.14. The variables of requests won over a file and over false, " +
			"and CONDA_SSL_VERIFY over every .condarc. With truststore on Linux conda read its own OpenSSL's file, or the one " +
			"SSL_CERT_FILE named, beside its list, and not the distribution's store, and on Windows it asked Windows. " +
			"Without truststore SSL_CERT_FILE and the platform's store changed nothing. What each way of writing " +
			"ssl_verify comes to was put to conda's own code the same day. Read beside it in conda's main branch, " +
			"base/constants.py, base/context.py, common/configuration.py and gateways/connection/session.py. No conda is " +
			"run: which installation a launcher on PATH belongs to is read from its first line, or on Windows from the " +
			"directory it is in. Not followed: a root in the Windows store under truststore, which was not measured, and " +
			"truststore on macOS.",
		FixSource: Measured,
		FixEvidence: "Measured 2026-12-23 with probe S48: a root appended to the list Conda keeps, and one in the file a " +
			"variable or ssl_verify named, was trusted by all three installations, so the command appends the certificate to " +
			"the file the row judged. A Conda on truststore whose list refuses on Windows takes the answer and the command of " +
			"the row for this account's store.",
	},
	{
		ID:      report.RuntimeAWSCLI,
		Runtime: report.RuntimeAWSCLI,
		AskedBy: report.RuntimeAzureCLI,
		TrustSource: "the list each AWS CLI of version 2 carries under awscli/botocore, or the file AWS_CA_BUNDLE, ca_bundle " +
			"of the profile in use or REQUESTS_CA_BUNDLE names, in that order, which takes its place; the platform's store " +
			"is never asked, and only a self-signed certificate ends a chain. The credentials file can name a ca_bundle " +
			"too, and is never opened, because it holds secret keys",
		Source: Measured,
		Evidence: "Measured 2026-12-23 with probe S48, thirty-three cases with a request over loopback as the signal: AWS CLI " +
			"2.44.7 in Amazon's image, and thirty-one of the cases with the same release on Windows Server 2025. AWS_CA_BUNDLE won over ca_bundle in ~/.aws/config, and that over REQUESTS_CA_BUNDLE, " +
			"while CURL_CA_BUNDLE, SSL_CERT_FILE and the platform's store changed nothing. An empty variable stopped the " +
			"program, a ~ in ca_bundle was not filled in, and AWS_CONFIG_FILE, AWS_PROFILE and AWS_DEFAULT_PROFILE chose " +
			"the file and the profile. An intermediate alone in the list was refused and a server whose certificate names no " +
			"authority key was trusted, though the program runs on Python 3.14. Read beside it in awscli/botocore 2.44.7 - " +
			"session.py, endpoint.py, configprovider.py, configloader.py and httpsession.py. No aws is run, and version 1 is " +
			"unknown.",
		FixSource: Measured,
		FixEvidence: "Measured 2026-12-23 with probe S48: a root appended to the list the AWS CLI carries, and one in the file " +
			"AWS_CA_BUNDLE, ca_bundle or REQUESTS_CA_BUNDLE named, was trusted, so the command appends the certificate to " +
			"the file the row judged.",
	},
}
