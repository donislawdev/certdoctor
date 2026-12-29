---
title: OpenSSL and its CA certificates
linkTitle: OpenSSL CA certificates
seoTitle: "openssl verify error 20: unable to get local issuer"
description: "Fix verify error:num=20 in openssl s_client and openssl verify: which cert.pem each openssl reads, what SSL_CERT_FILE changes, and the command to run."
lead: "Every openssl reads the list it was built to read. One machine often has several, and on Windows one installed on its own has no list at all."
---

## Which list openssl reads

`openssl version -d` prints the folder an openssl was built for. There it looks for a file, `cert.pem`, and for a directory, `certs`, and uses both. In the directory only a file named after a hash of the certificate's subject counts, such as `4a6481c9.0`. A certificate copied there under a name of its own is not seen.

`SSL_CERT_FILE` names another file in place of `cert.pem`, and `SSL_CERT_DIR` another directory in place of `certs` ([OpenSSL documentation](https://docs.openssl.org/master/man7/openssl-env/)). Each replaces only its own half.

| Where the openssl comes from | What it reads |
|---|---|
| Debian 13, Ubuntu 26.04, Alpine, Arch, Red Hat | the CA bundle of the distribution |
| Fedora 44, Ubuntu 22.04 | a directory of hashed names, and no file |
| openSUSE, SLES | `/var/lib/ca-certificates/ca-bundle.pem`, although `openssl version -d` prints `/etc/ssl` |
| Git for Windows | a `cert.pem` inside the Git installation |
| OpenSSL installed on its own on Windows | nothing, so it refuses every server |
| macOS | a file of its own, and then macOS itself |

## See which list each one reads

```
certdoctor https://the-url-that-fails/
```

Every openssl on PATH gets a row in the trust matrix. Cert Doctor asks each one which folder it was built for, reads the list there, and has that openssl check a certificate from the list. The row then names a list this openssl really uses, not the one it should be using.

## Add the root

The command on the row appends the certificate to the exact file that openssl reads:

```
cat '<certificate.pem>' >> '/etc/ssl/certs/ca-certificates.crt'
```

Every other program that reads the file trusts the certificate too. An update of the distribution's certificates can write the file again without it. [The Linux CA bundle](/guides/linux-ca-bundle/) shows the way that lasts.

An openssl that reads only a directory gets a sentence instead of a command, because a certificate counts there only under its hash. `update-ca-certificates` on Debian and Ubuntu and `update-ca-trust` on Fedora put it there under the right name.

## An openssl with no list

OpenSSL installed on its own on Windows brings no authorities. It prints `verify error:num=20` for every server, a healthy one included. Its row says so, and does not count as a refusal of the server you asked about. From OpenSSL 3.2 it can use the Windows stores:

```
openssl s_client -connect example.com:443 -CAstore org.openssl.winstore://
```

In a container, the same error for every server usually means the `ca-certificates` package is not installed.

## What not to do

- **Do not take a connection for trust.** `openssl s_client` prints the error and connects anyway. Add `-verify_return_error` to make it stop, as other programs do.
- **Do not set `SSL_CERT_FILE` for the whole account to a file with one certificate.** Python, curl and programs written in Go read the variable too, and would then refuse every other site.
