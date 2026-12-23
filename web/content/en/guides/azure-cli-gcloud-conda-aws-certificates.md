---
title: Azure CLI, gcloud, Conda and AWS CLI certificates
linkTitle: Azure CLI, gcloud, Conda, AWS CLI
seoTitle: "Azure CLI, gcloud, Conda, AWS CLI: certificate verify failed"
description: "Fix CERTIFICATE_VERIFY_FAILED in the Azure CLI, gcloud, Conda and AWS CLI behind a corporate proxy: which CA file each one reads and what replaces it."
lead: "Each of these programs brings a Python and a list of authorities of its own. A company root in the system's store does not reach them."
---

## Which list each one reads

None of the four asks the Windows store or the Linux bundle on its own. Each carries a file of root authorities inside its installation, and a setting can name another file:

| Program | Its own list | A file named instead, the first one set |
|---|---|---|
| Azure CLI | `certifi/cacert.pem` beside its Python | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` |
| gcloud | `lib/third_party/certifi/cacert.pem` in the SDK | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, the property `core/custom_ca_certs_file` |
| Conda | `ssl/cacert.pem` in the installation, or `certifi/cacert.pem` in one from Anaconda | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `ssl_verify` in `.condarc` or `CONDA_SSL_VERIFY` |
| AWS CLI version 2 | `awscli/botocore/cacert.pem` | `AWS_CA_BUNDLE`, `ca_bundle` of the profile, `REQUESTS_CA_BUNDLE` |

**A file named this way replaces the program's own list, it does not add to it.** A file holding only your company's root makes the program refuse every site that does not go through the company's proxy. Put the public authorities in it too, for example by copying the program's own list and adding your root at the end.

`SSL_CERT_FILE` changes nothing for any of them, apart from a Conda set to `ssl_verify: truststore`.

## See what each one needs

```
certdoctor https://management.azure.com/
```

Every Azure CLI, gcloud, Conda and AWS CLI version 2 on PATH gets a row in the trust matrix, named `azure-cli`, `gcloud`, `conda` and `aws-cli`. The row says which file the program reads on this machine, which setting chose it, and whether that file trusts what the server sent. Cert Doctor reads the files and the settings. It does not start any of these programs.

## Add the root

The command on the row appends the certificate to the exact file the program reads:

```
cat '<certificate.pem>' >> '/opt/az/lib/python3.14/site-packages/certifi/cacert.pem'
```

**An update of the program writes its own list again, without your certificate.** Run the command once more after an update, or keep a file of your own, with the public authorities and your root, and name it in the setting from the table. An update does not touch that file.

Conda can also be told to ask the operating system beside its own list, with `conda config --set ssl_verify truststore` ([Conda documentation](https://docs.conda.io/projects/conda/en/latest/user-guide/configuration/settings.html)). On Windows a company root that IT put into the Windows store then reaches Conda.

## What not to do

`AZURE_CLI_DISABLE_CONNECTION_VERIFICATION`, `gcloud config set auth/disable_ssl_validation true` and `conda config --set ssl_verify false` turn the check off, and the program then sends your credentials to any server that answers. The Azure CLI reads its variable as a switch: any text in it, `0` and `false` included, turns the check off. A row in the trust matrix says `checks no certificate` when one of them is set.
