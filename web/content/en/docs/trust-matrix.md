---
title: The trust matrix
seoTitle: Trust matrix - which trust stores on this machine refuse
description: "Cert Doctor asks every trust store on the machine - Windows, Linux, each JDK, git, curl, node, Python, pip, Azure CLI, .NET, WSL - and prints the fix."
lead: "The browser works, curl works, the application does not. That is several trust stores disagreeing, and the trust matrix shows which."
---

## Why there is more than one answer

Every runtime keeps its own idea of whom to trust. Java keeps a `cacerts` file in every installation, and a developer machine often has several JDKs, of which somebody fixed one. Git for Windows carries its own bundle. Node.js is built with its own list, and npm, yarn and pnpm up to version 11 trust that list unless their configuration gives them one of their own. Python and pip each read the list they were set up with. The Azure CLI, gcloud, Conda and the AWS CLI each bring a list of their own. .NET and PowerShell on Windows ask the Windows store. A certificate your company added to the Windows store reaches some of these and not others, which is why one program connects and the next one does not.

The trust matrix asks each of them the same question about the same chain: does this store trust what the server presented?

## The stores it asks

One row per store, not per runtime:

| Row | Which store |
|---|---|
| `system-store` on Windows | the Windows certificate store, twice: as your account sees it (`CurrentUser`) and as services see it (`LocalMachine`) |
| `system-store` on Linux | the CA bundle of the distribution |
| `wsl` | on Windows, the CA bundle of each WSL distribution that is running, one row for each |
| `java` | the `cacerts` of every JDK and JRE it finds, each as its own row |
| `git` | every `git` it finds, and the bundle each one reads |
| `curl` | every `curl` it finds, and which store each one reads |
| `openssl` | every `openssl` on PATH, by the list it was built to read, or the one `SSL_CERT_FILE` and `SSL_CERT_DIR` name |
| `node` | every `node` on PATH, by the list that binary trusts |
| `npm`, `yarn` | every `npm` and `yarn` on PATH, by the list of the node it runs on, or by the list its configuration gives it |
| `pnpm` | every `pnpm` on PATH, the same way up to pnpm 11. pnpm 12 needs no node and is judged by this machine's own store |
| `python` | every Python on PATH, by the list its `ssl` module trusts |
| `pip` | the `pip` of each Python, by its own rule |
| `azure-cli`, `gcloud`, `conda`, `aws-cli` | every Azure CLI, Google Cloud CLI, Conda and AWS CLI version 2 on PATH, by the list it carries, or by the file its settings or a variable name |
| `dotnet`, `pwsh`, `powershell` | on Windows, every `dotnet`, PowerShell 7 and Windows PowerShell on PATH, by this account's Windows store |

The report lists the families it asked, so a missing row always means nobody looked, never that a store agreed. On the machine Cert Doctor was built on, one run in November 2026 read seventeen stores, eight of them Java runtimes.

## The command each store gets

A store that refuses because it does not know the authority gets the command that adds the certificate to it. The commands only ever add: none of them removes or replaces what a store already holds.

| Store | The command, in the form a row prints it |
|---|---|
| Windows, `LocalMachine` | `certutil -addstore Root "<certificate.pem>"`, which needs administrator rights |
| Windows, `CurrentUser` | `certutil -user -addstore Root "<certificate.pem>"`, after which Windows asks you to confirm |
| a JDK or JRE | that installation's own `keytool -importcert` into its own `cacerts`, with the real paths |
| git, curl, openssl, a Linux bundle, the list of an Azure CLI, gcloud, Conda or AWS CLI, a CA file Python, pip, npm, yarn or pnpm reads | an append of the certificate to that exact file: `cat` on Linux and macOS, `cmd /c copy /b` on Windows |
| a WSL distribution | one line you run in Windows, which adds the certificate to the distribution's bundle and leaves a copy in the folder that bundle is rebuilt from |
| node | `NODE_USE_SYSTEM_CA=1` when the system's own list would close the chain, otherwise an append to the file `NODE_EXTRA_CA_CERTS` names, or setting that variable |
| Python on Windows | this account's Windows store, because that is where its list comes from |

A row says when its command needs administrator or root rights, and why. It also says what to watch: a package manager or a runtime update can rewrite a bundle and drop an appended certificate, and a newer JDK brings its own `cacerts`.

Cert Doctor prints these commands. It never runs them. Each one has placeholders you replace first, named on the row's `replace first:` line.

## Saving the root for the commands

When one store on this machine trusts the chain and another does not, `--save-ca <file>` saves the root the trusting store holds to the file you name:

```
certdoctor https://api.example.com/ --save-ca company-root.pem
```

The commands then carry the file's full path instead of `<certificate.pem>`, and keytool a name made from the authority and its fingerprint instead of `<alias>`, such as `corp-root-ca-3f2a1b9c`. Cert Doctor saves only a certificate a store on this machine already trusts, never one the server sent, so it copies trust the machine already gives rather than creating new trust. When no store trusts the chain, nothing is saved and the run says why. An existing file is replaced only when it is itself one certificate, such as the file an earlier run saved.

## When a row points at another

A program that judges by another store says so instead of repeating it. curl built on Schannel, the Windows TLS library, trusts what this account's Windows store trusts, so its row points at that store's row and command. .NET, PowerShell 7 and Windows PowerShell on Windows do the same. Unlike curl, they do not ask whether a certificate was revoked, which is why `Invoke-WebRequest` can connect where curl stops at a revocation check. On Linux, a `curl` or `git` from the distribution's own packages that reads the distribution's bundle points at that bundle's row. An `npm`, `yarn` or `pnpm` given no list of its own trusts what the node it runs on trusts, so its row points at that node's row and command. pnpm 12 trusts this machine's own store instead, and its row points there.

## An openssl with no list

OpenSSL installed on its own on Windows brings no authorities, and so does an openssl in a container without the `ca-certificates` package. Such an openssl refuses every server, so its refusal says nothing about the one you asked about. Its row says that it has no list and how to give it one, and the exit code does not change because of it. [OpenSSL and its CA certificates](/guides/openssl-ca-certificates/) says which list each openssl reads.

## How a WSL distribution is read

A WSL distribution is a Linux of its own. Its `curl` and `git` read the CA bundle inside it and take nothing from the Windows stores, so a company root installed in Windows does not reach them. On Windows, Cert Doctor reads that bundle through `wsl.exe` and changes nothing in the distribution.

A distribution that is not running is not started, because looking into it would start it. Its row says so: start the distribution, for example by opening its terminal, and run Cert Doctor again. Docker Desktop's own distributions have no row, because no program of yours runs in them.

The command is run in Windows, in the Command Prompt or in PowerShell, and needs no administrator rights. It works as root inside the distribution, which WSL allows your account without a password. The programs that read the bundle trust the certificate the next time they start. In Fedora and the distributions made from Red Hat's, OpenSSL and Python see it only after `update-ca-trust` is run there, and the row says so.

One row covers one bundle. Java, Node.js and pip inside the distribution can have lists of their own, and those are not asked from Windows. To have them judged, run the Linux Cert Doctor inside the distribution.

## How npm's configuration is read

Cert Doctor reads npm's configuration as npm 8 and later read it: npm's defaults, the `npmrc` file inside npm, the global `npmrc`, your `.npmrc` and the `npm_config_` variables, with a later place winning over an earlier one. A list npm is given replaces every list its node would trust, `NODE_EXTRA_CA_CERTS` included, so an npm with `cafile` or `ca` set is judged by that list alone. For `cafile` the row gives the command that appends the certificate to the file it names, which npm reads each time it starts. A list written into `.npmrc` as `ca` gets no command, because a certificate file appended to `.npmrc` would not be read as one.

A project's own `.npmrc` is not read, because which one npm uses depends on the directory it is started in. An npm older than 8, a `ca` set in an `npm_config_ca` variable, or a configuration Cert Doctor cannot read the way npm would gives a row that says why it was not judged.

## How yarn's and pnpm's configuration is read

yarn and pnpm look in other places than npm does, and each release line has its own. Cert Doctor reads which version a launcher starts from the installed files. It never runs yarn or pnpm to ask, because either may download another version when it starts.

| Program | Where a list of its own comes from | What turns its check off |
|---|---|---|
| yarn 1 | `cafile` or `ca` in `.yarnrc` or `.npmrc`, or a `yarn_cafile` or `npm_config_cafile` variable | `strict-ssl false` in `.yarnrc`, or `YARN_STRICT_SSL=false`. The same setting in `.npmrc` does nothing here |
| yarn 4 | `httpsCaFilePath` in your `.yarnrc.yml`, or `YARN_HTTPS_CA_FILE_PATH`. It reads no `.npmrc` | `enableStrictSsl: false` in `.yarnrc.yml`, or `YARN_ENABLE_STRICT_SSL=false` |
| pnpm 8, 9 and 10 | `cafile` or `ca` in `.npmrc`, `ca` in pnpm's own `rc`, or an `npm_config_cafile` variable | `strict-ssl=false` in the same files, or `npm_config_strict_ssl=false` |
| pnpm 11 | `cafile` or `ca` in `.npmrc` or in pnpm's own `auth.ini`, `cafile` in its `config.yaml`, or a `pnpm_config_cafile` variable | `strict-ssl=false` in the same two files, `strictSsl: false` in `config.yaml`, or `pnpm_config_strict_ssl=false` |
| pnpm 12 | `cafile` and `ca` in `.npmrc` or `auth.ini`, both counting when both are set | the same as pnpm 11 |

A list of its own replaces every list the node would trust, `NODE_EXTRA_CA_CERTS` included. pnpm 12 is the exception: its list replaces this machine's store, and the certificates `NODE_EXTRA_CA_CERTS` names are added to whichever it uses.

pnpm 12 also refuses a server whose own certificate says it is a certificate authority, as a self-signed certificate made for a development server often does. No certificate added to a store changes that, so the row names the rule and gives no command. The fix is a server certificate that is not marked as an authority.

Some of them get a row that says why they were not judged: yarn 2 and 3, a pnpm started through Corepack, which starts the version each project names, a pnpm with a list set only for the registry you diagnose, and any of them whose `ca` is set where Cert Doctor does not read one, such as a variable or pnpm 11's `config.yaml`. A yarn started through Corepack is judged when nothing set on this machine would make its versions answer differently. A project's own files are not read, for the same reason as npm's.

## How the Azure CLI, gcloud, Conda and the AWS CLI are read

Each of these programs brings a Python of its own and a list of authorities inside its installation, and does not ask this machine's store on its own. Cert Doctor finds the installation from the launcher on PATH, reads its files and settings, and starts none of them. A file one of these settings names replaces the program's list, and where several are set, the first in the row wins:

| Program | What names another list |
|---|---|
| Azure CLI | `REQUESTS_CA_BUNDLE`, then `CURL_CA_BUNDLE` |
| gcloud | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, then the property `core/custom_ca_certs_file`. With a proxy in gcloud's own properties, the two variables do nothing |
| Conda | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, then `ssl_verify` from `CONDA_SSL_VERIFY` or a `.condarc` file |
| AWS CLI version 2 | `AWS_CA_BUNDLE`, `ca_bundle` of the profile in use, then `REQUESTS_CA_BUNDLE` |

A Conda with `ssl_verify` set to `truststore` asks the operating system as well as its list, and its row says `truststore`. On Windows, when its own list refuses, the row points at this account's Windows store.

The command appends the certificate to the file the program reads. When that file is the program's own list, an update of the program writes it again without the certificate, and the row says so. [Azure CLI, gcloud, Conda and AWS CLI certificates](/guides/azure-cli-gcloud-conda-aws-certificates/) says how to keep the change.

Some of them get a row that says why they were not judged: an Azure CLI from pip or Homebrew, version 1 of the AWS CLI, and any of them with a package that makes its Python ask the operating system, such as `pip-system-certs`. The AWS credentials file can name a `ca_bundle` too. Cert Doctor never opens that file, because it holds secret keys, and the command on the row says so.

## When a program checks nothing

A program can be set up to accept whatever certificate a server sends. Its connection then works through a forged server too, so it is not a store that agrees. Its row says `checks no certificate`, names the setting and where it is set, and carries no command, because no store decides anything for it. Cert Doctor reads these settings:

| Program | The setting |
|---|---|
| git | `GIT_SSL_NO_VERIFY` set to any value, or `http.sslVerify` set to false in git's configuration |
| node | `NODE_TLS_REJECT_UNAUTHORIZED=0`. Code that asks for the check itself still gets it |
| npm | `strict-ssl` set to false in an `.npmrc` file or an `npm_config_strict_ssl` variable. `NODE_TLS_REJECT_UNAUTHORIZED=0` does not reach npm, which asks for the check itself |
| yarn, pnpm | the settings in the last column of the table above. `NODE_TLS_REJECT_UNAUTHORIZED=0` does not reach them either |
| pip | `trusted-host` in a pip configuration file, or `PIP_TRUSTED_HOST`, when it names the server you diagnose |
| Azure CLI | `AZURE_CLI_DISABLE_CONNECTION_VERIFICATION` set to any text, `0` and `false` included |
| gcloud | the property `auth/disable_ssl_validation`, or `CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION`, when neither `REQUESTS_CA_BUNDLE` nor `CURL_CA_BUNDLE` is set |
| Conda | `ssl_verify` set to false, or `CONDA_SSL_VERIFY`, when neither of those two variables is set |
| curl | `insecure` in curl's configuration file, such as `.curlrc`, when nothing else in that file could change it |

The layer's sentence counts these programs apart from the stores. When nothing else is wrong, the sentence at the top of the report names the first of them after "but".

## How the Windows store is asked

The Windows store is asked with every network retrieval switched off. Windows would otherwise fetch a missing certificate from an address written into the certificate by the server you are diagnosing, and Cert Doctor connects only where you point it. A public root that Windows simply has not downloaded yet is told apart from an authority nobody installed by reading this machine's own copy of Microsoft's root program list.

## Who signed the certificate

Above the rows, the matrix says who signed the server's certificate and how many stores on this machine hold that authority. When the signer is an authority some stores hold and others do not, that is usually a company root or a TLS inspection product that reached only part of the machine. [TLS inspection](/guides/tls-inspection-corporate-proxy/) says how to read that.
