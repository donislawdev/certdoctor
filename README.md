# Cert Doctor 🩺 - find out why this machine cannot connect to that URL, and what to run to fix it
<p align="center">
  <b>Follow me:</b>
  &nbsp
  <a href="https://discord.gg/bDTu8HX"><img src="https://cdn.simpleicons.org/discord/5865F2" alt="Discord" height="26" align="absmiddle"></a>
  &nbsp
  <a href="https://facebook.com/donislawdev"><img src="https://cdn.simpleicons.org/facebook/0866FF" alt="Facebook" height="26" align="absmiddle"></a>
  &nbsp
  <a href="https://x.com/donislawdev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/x/FFFFFF"><img src="https://cdn.simpleicons.org/x/000000" alt="X (Twitter)" height="26" align="absmiddle"></picture></a>
  &nbsp
  <a href="https://bsky.app/profile/donislawdev.bsky.social"><img src="https://cdn.simpleicons.org/bluesky/0285FF" alt="Bluesky" height="26" align="absmiddle"></a>
  &nbsp
 <a href="https://store.steampowered.com/developer/DonislawDev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/steam/FFFFFF"><img src="https://cdn.simpleicons.org/steam/000000" alt="Steam" height="26" align="absmiddle"></picture></a>
</p>

[![CI](https://github.com/donislawdev/certdoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/donislawdev/certdoctor/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/donislawdev/certdoctor?sort=semver)](https://github.com/donislawdev/certdoctor/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/donislawdev/certdoctor/total)](https://github.com/donislawdev/certdoctor/releases)
[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D6)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-FCC624)
![Platform: macOS](https://img.shields.io/badge/platform-macOS-000000)
[![Website](https://img.shields.io/badge/website-certdoctor.donislawdev.com-e4573f)](https://certdoctor.donislawdev.com/)

**Cert Doctor** is a GUI/CLI tool for QA engineers, helpdesk and
DevOps - for anyone who has read `PKIX path building failed` or
`unable to get local issuer certificate` on a corporate laptop, behind a proxy, or inside a
container that cannot do what the host does without trouble. Point it at
the URL that fails. It walks the whole path in one run - DNS, proxy and PAC script, TCP, TLS - and
then does the part no other tool does: it asks **each trust store on the machine**, one by one,
whether it trusts what the server presented, and prints the command that would fix each store that
does not, with the real paths from your machine in it. `curl -v` and `openssl s_client` answer for
one program. Cert Doctor answers for the Windows store or the Linux CA bundle, every Java installation,
every `git`, `curl` and `openssl`, every `node`, every Python and the `pip` of each it finds, the Azure CLI,
`gcloud`, Conda and the AWS CLI, and .NET and PowerShell on Windows - and tells you whether the fault
is on this machine at all.

⭐ **If it ended a "works on my machine" argument, leave a star.** That is how the next person
staring at `PKIX path building failed` finds out it exists.

**What it can do**

- **Say whose problem it is** - this machine, or the server. A server that does not send its
  intermediate certificate is named as the server's fault, with the evidence to paste into a ticket.
- **One row per trust store, not per runtime** - the Windows store as your account sees it and as
  services see it, the Linux CA bundle, every JDK and JRE separately, every `git`, `curl`, `openssl`, `node`,
  `npm`, `yarn`, `pnpm`, Python and `pip` it finds, every Azure CLI, `gcloud`, Conda and AWS CLI with
  the list each brings along, and on Windows .NET, PowerShell 7, Windows PowerShell and each WSL
  distribution that is running. On the machine it was built on, one run in November 2026 read
  seventeen stores, eight of them Java runtimes.
- **Print the command that fixes each store** - `certutil`, `keytool` with the real `cacerts` path of
  that JDK, an append to git's own bundle - and say when it needs administrator rights. It prints
  them. It never runs them.
- **Notice TLS inspection without accusing anyone** - who signed the certificate, how many stores on
  this machine know that authority, and the product's name when it is one Cert Doctor recognises.
- **Read your proxy settings the way your programs do** - the environment variables, the Windows
  Internet Settings that Edge, Chrome and .NET follow, and the WinHTTP settings that services follow,
  side by side. It runs your PAC script in a sandbox to see where your URL really goes, and asks the
  proxy whether it wants credentials. On Windows with automatic proxy detection on, it asks Windows
  where the network's PAC script is and runs that one too.
- **Tell you which programs go past the proxy** - `git`, `npm` and Java do not read the Windows proxy
  settings, so the browser works and they do not. For each program on your PATH the report says
  whether it uses the proxy for this URL and what decides that, and prints the command that sends it
  through.
- **Look at DNS twice** - every configured resolver asked directly, and the system resolver, with the
  difference classified: split horizon, a leak past a VPN, a name that resolves nowhere.
- **Try every address** - a TCP connection to each address the name resolves to, and the full
  certificate chain from each one, with fingerprints and validity dates.
- **Write a report for the ticket** - terminal, Markdown, one self-contained HTML page, or JSON with a
  schema for CI. `--redact` masks host names, and the account name in file paths. Credentials are
  masked always.
- **Change nothing and call nobody** - it writes only what you ask for, at a path you name: the
  report, and with `--save-ca` the certificate of an authority this machine already trusts. The
  window keeps its own settings in one file. It connects only where you pointed it: no telemetry, no
  update check.
- **Ship the command line as one static binary** - nothing to install next to it, and it runs as it
  is inside Alpine and Ubuntu images.
- **Show the same report in a window** - `certdoctor-gui`, for Windows, Linux and macOS: type the
  address, press Diagnose, read the report and save it as HTML, Markdown or JSON. The window runs the
  command line next to it, so it knows nothing the command line does not. After a fix, **Run again** says
  what changed since the run before, down to each trust store. The window speaks English and Polish,
  and its **Settings** tab holds the language, the size of the text and what every diagnosis starts
  with. The report itself is in English.
- **Decode and test offline** - a [JWT decoder](https://certdoctor.donislawdev.com/tools/jwt-decoder/),
  a [certificate decoder](https://certdoctor.donislawdev.com/tools/certificate-decoder/) for PEM, CRT
  and DER files and whole chains, a [CSR decoder](https://certdoctor.donislawdev.com/tools/csr-decoder/)
  that says what a public certificate authority will refuse, and a
  [NO_PROXY tester](https://certdoctor.donislawdev.com/tools/no-proxy/) that shows which programs go
  through the proxy for an address. Each reads only what you give it and connects to nothing -
  `certdoctor tool` in a terminal, **Tools** in the window. More in [Tools](#tools) below.
- **Work with your AI assistant** - Claude, VS Code with Copilot, Codex, Gemini and other apps that
  use MCP servers can run a diagnosis, read the report and tell you in plain words what to run. It is off until you
  turn it on, and you choose what they may do. More in
  [With an AI assistant](#with-an-ai-assistant) below.

<p align="center">
  <img src=".github/certdoctor-in-action.webp" width="860" alt="The Cert Doctor window diagnosing a website on Windows: the verdict on top, the layers on the left, then the trust matrix with every store on the machine trusting the site. Then the Tools tab, where the certificate decoder reads an expired self-signed certificate and the JWT decoder reads a token.">
</p>

<p align="center">
  <img src=".github/certdoctor-star.gif" width="860" alt="The Star button on the page of this repository, clicked, turning into Starred.">
</p>

<!-- The star GIF goes here, recorded on this repository now that it is public. -->

---

## Try it on a broken site

[badssl.com](https://badssl.com/) keeps deliberately broken HTTPS sites for exactly this. Three of
them, with the first sentence Cert Doctor prints at the top of each report:

```
certdoctor https://incomplete-chain.badssl.com/
```

> The server presented 1 certificate(s) and did not send the issuer of the first one, so only a
> client that already holds it can build a path, and none of the 10 store(s) assessed here built
> one - this is a fact about the server rather than about this machine.

```
certdoctor https://untrusted-root.badssl.com/
```

> CN=BadSSL Untrusted Root Certificate Authority,O=BadSSL,L=San Francisco,ST=California,C=US signed
> this certificate, and none of the 13 store(s) assessed here holds an anchor for it.

```
certdoctor https://expired.badssl.com/
```

> The server's certificate CN=*.badssl.com,OU=Domain Control Validated+OU=PositiveSSL Wildcard
> expired on 2015-04-12 - this machine's clock reads 2026-12-23 (UTC).

The first one depends on your machine. When one of its stores already holds the certificate the
server left out, the sentence counts the stores that have it and those that do not, and the `L4` line
says what the server did not send.

The second one is where the trust matrix earns its place. Every store it could read refuses, and
every store that can be given the root carries the command that would add it there, with this
machine's paths in it.
curl built on Schannel, and git set to use Schannel, judge by this account's Windows store, so their
rows point at that store's command rather than carrying one of their own. An excerpt from a Windows
machine, with `...` where lines were left out:

```
      system-store LocalMachine does NOT trust the presented chain (94 anchors) - the store holds no
        certificate that signed what the server sent  detected
        needs elevated rights: the LocalMachine store is read by every account and every service on
                               this machine, so changing it needs administrator rights
        run: certutil -addstore Root "<certificate.pem>"
        replace first: <certificate.pem>
        note: programs that carry a store of their own - git and java among them - do not read this
              one, so their rows need their own commands
      ...
      each of 8 java stores does NOT trust the presented chain - the store holds no certificate that
        signed what the server sent  detected
        needs elevated rights: this store is outside this account's own files, so it belongs to
                               every account on the machine
        ...
        C:\Program Files\OpenJDK\jdk-21.0.2 (106 anchors)
          run: "C:\Program Files\OpenJDK\jdk-21.0.2\bin\keytool" -importcert -trustcacerts -keystore "C:\Program Files\OpenJDK\jdk-21.0.2\lib\security\cacerts" -storepass changeit -alias "<alias>" -file "<certificate.pem>"
        ...
        replace first: <alias>, <certificate.pem>
        note: installing a newer build of this runtime brings its own store and does not carry this
              certificate across, and the line is for the Command Prompt (cmd.exe) - PowerShell runs
              it only with & and a space put before it
      each of 2 curl stores does NOT trust the presented chain - it judges by system-store
        CurrentUser, which refuses it, because the store holds no certificate that signed what the
        server sent  detected
        C:\Program Files\Git\ucrt64\bin\curl.exe (94 anchors)
        C:\Windows\system32\curl.exe (94 anchors)
```

The report is laid out 100 columns wide. Sentences wrap at their spaces. A command, a fingerprint, a
certificate's name and a value read off the machine are never broken - a command broken over two
lines would be pasted as two, so a line that runs past the edge is one meant to be copied whole.

**Do not run those for badssl.com.** That root is untrusted on purpose, and trusting it would make
every store on your machine accept a certificate nobody vouches for. The commands are there for the
day the refused root is your own company's.

**On that day, `--save-ca <file>` fills in `<certificate.pem>` for you.** When one store on this
machine trusts the chain and others do not - a company root in the Windows store that Java, git or
Python lack is the usual case - Cert Doctor saves the root that store trusts to the file you name.
The commands then
carry its full path, and keytool a name built from the authority and its fingerprint, such as
`corp-root-ca-3f2a1b9c`. It never saves a certificate the server sent, only one this machine
already trusts, and it replaces an existing file only when that file is itself one certificate.

---

## Download and run

**Download a release.** Take the archive for your system from the
[releases page](https://github.com/donislawdev/certdoctor/releases/latest) and unpack it - the
programs run from wherever you unpack them. On Windows on x64 you can [install it](#install-it-on-windows)
instead.

| Your system | The archive | What you run |
|---|---|---|
| Windows on x64 | `certdoctor_<version>_windows_amd64.zip` | `certdoctor.exe`, signed |
| Windows on Arm | `certdoctor_<version>_windows_arm64.zip` | `certdoctor.exe`, signed |
| Linux on x64 | `certdoctor_<version>_linux_amd64.tar.gz` | `./certdoctor`, one static file |
| Linux on Arm | `certdoctor_<version>_linux_arm64.tar.gz` | `./certdoctor`, one static file |
| macOS on Apple silicon | `certdoctor_<version>_macos_arm64.tar.gz` | `./certdoctor`, a link into `certdoctor.app`, signed and notarised |

**The window, `certdoctor-gui`,** has archives of its own, for three systems. Each carries the
command line as well, because the window runs it:

| Your system | The archive | What you run |
|---|---|---|
| Windows on x64 | `certdoctor-gui_<version>_windows_amd64.zip` | `certdoctor-gui.exe`, signed |
| Linux on x64 | `certdoctor-gui_<version>_linux_amd64.tar.gz` | `./certdoctor-gui` |
| macOS on Apple silicon | `certdoctor-gui_<version>_macos_arm64.tar.gz` | `certdoctor-gui.app`, signed and notarised |

Every archive also carries `LICENSE`, `THIRD-PARTY-NOTICES.md` and this README, and the window's
archives `THIRD-PARTY-NOTICES-GUI.md` too. There is no build for Intel Macs.

**Keep the files of the window's archive together.** The window starts the `certdoctor` that sits
next to it. On Windows, the `opengl` folder holds a software renderer: on a machine whose graphics
driver offers no OpenGL 2.1 - a virtual machine without 3D acceleration, or a Remote Desktop
session - the window starts again with it, by itself.

**On macOS, keep each bundle and the links next to it together.** The signature and Apple's
notarisation ticket belong to the bundle, so a program copied out of it on its own is not the
program Apple checked.

**On Linux, the command line needs no C library**, so the same file runs in Alpine, in Ubuntu and in
an image with nothing else in it. `certdoctor --license` prints the notices that travel with it. The
window is different: it needs a desktop session with OpenGL, and loads `libGL.so.1` and
`libwayland-client.so.0`, which a desktop installation has. It also needs the GNU C library,
glibc, 2.38 or newer - `ldd --version` prints the one you have.

### Install it on Windows

| Your system | The installer | What you run |
|---|---|---|
| Windows on x64 | `certdoctor-setup_<version>_windows_amd64.msi` | Cert Doctor from the Start menu, and `certdoctor` in a terminal |

The installer puts the window and the command line in `C:\Program Files\Cert Doctor` for every
account on the machine, adds that folder to the system `PATH` and puts Cert Doctor in the Start
menu. Installing asks for administrator rights - running Cert Doctor does not. The installer is
signed, and the files it installs are the files of the window's archive for Windows. A terminal
that was already open does not see the new `PATH`, so open a new one to type `certdoctor`.

**A newer version installs over the older one, and closes nothing.** If Cert Doctor is running at
the time, Windows asks you to close it or to restart later, and the next start is the new version.
An older version does not install over a newer one.

**To remove it,** uninstall Cert Doctor in Settings, under Apps. The programs, the Start menu entry
and the `PATH` entry go. A file you put in that folder yourself stays, and so do the window's
settings in your user folder.

### Check what you downloaded

Each release lists the digest of every file it publishes in `verify-SHA256SUMS.txt`. Download it
next to the archive, then:

```
sha256sum -c --ignore-missing verify-SHA256SUMS.txt        # Linux
shasum -a 256 -c --ignore-missing verify-SHA256SUMS.txt    # macOS
```

On Windows, in PowerShell, `True` beside a file means it is the file the release published:

```
$listed = (Get-Content verify-SHA256SUMS.txt) -replace ' .*'
Get-FileHash certdoctor*.zip, certdoctor*.msi | ForEach-Object { "$($_.Hash -in $listed)  $(Split-Path -Leaf $_.Path)" }
```

A digest file from the same page only proves that the two agree. What proves where they came from is
a statement GitHub signed when the release was made, and the [GitHub CLI](https://cli.github.com/)
checks it:

```
gh attestation verify <the archive> -R donislawdev/certdoctor --predicate-type https://spdx.dev/Document/v2.3
```

That statement is the bill of materials - every module compiled into the program, the Go toolchain
included, with its licence and version - and it covers every file of the release. The predicate
type has to be given, because without it `gh` asks for build provenance, which is a different
statement. A **Linux** archive is exactly the bytes the build produced, so the build's own
provenance answers for it too:

```
gh attestation verify <the archive> -R donislawdev/certdoctor
```

The Windows and macOS archives and the installer were signed after the build, so their bytes are no
longer the build's, and that second command finds nothing for them by design. The signature answers
for them instead: Windows checks it when the program starts, and shows whose it is when the
installer asks for administrator rights, and on macOS `spctl -a -vv certdoctor.app` - or
`certdoctor-gui.app` - asks Gatekeeper.

### Build it from source

**With Go installed** (1.27.5 or newer), from a clone:

```
git clone https://github.com/donislawdev/certdoctor
cd certdoctor
CGO_ENABLED=0 go build ./cmd/certdoctor
```

In PowerShell, set the variable on its own line first: `$env:CGO_ENABLED = "0"`, then
`go build ./cmd/certdoctor`. `CGO_ENABLED=0` gives the same static binary the releases carry, the
one that runs in an Alpine image as it is.

`go install` with `@latest` does not work here: this module's `go.mod` points one library of the
window at a copy kept in the repository, and `go install` refuses a module that replaces another. A
clone builds as above.

### Inside a container

Copy the Linux binary in and run it there - the report then describes the container, not the host:

```
docker cp certdoctor my-container:/tmp/certdoctor
docker exec my-container /tmp/certdoctor https://api.example.com/
```

---

## Two minutes with it

```bash
# The question this tool exists for: why does this URL fail here?
certdoctor https://api.example.com/

# A short text to paste into a ticket: the verdict, the layers that did not pass, the server's certificates
certdoctor https://api.example.com/ --redact --format ticket

# The whole report to attach to one, with host names and the account name in paths masked
certdoctor https://api.example.com/ --redact --format md --out report.md

# One HTML page with no script in it and nothing fetched from anywhere
certdoctor https://api.example.com/ --format html --out report.html

# JSON for a pipeline, validated against its schema before it is printed
certdoctor https://api.example.com/ --json > report.json

# The same report as a page later, from the JSON, without running anything again
certdoctor --from report.json --format html --out report.html

# Ask about a PAC script your machine does not name, which is the only way to ask on Linux
certdoctor https://api.example.com/ --pac-url http://wpad.example.com/proxy.pac

# Save the root one store here trusts, so the commands for the other stores can use it
certdoctor https://api.example.com/ --save-ca company-root.pem
```

The report opens with **one sentence naming the cause** in the words of the layer that decided it.
The numbers come after that sentence, then every layer with its evidence, then the notes saying what
was not looked at. Every flag is in `certdoctor --help`, and
[the documentation](https://certdoctor.donislawdev.com/docs/) walks through a report line by line.

<details>
<summary><strong>Table of contents</strong></summary>

- [Symptoms](#symptoms)
- [Why this exists](#why-this-exists)
- [What it checks, layer by layer](#what-it-checks-layer-by-layer)
- [What makes it different](#what-makes-it-different)
- [Using it in CI](#using-it-in-ci)
- [Honest limits](#honest-limits)
- [What it will never do](#what-it-will-never-do)
- [Your report contains internal data](#your-report-contains-internal-data)
- [Questions](#questions)
- [Found a case it gets wrong?](#found-a-case-it-gets-wrong)
- [License](#license)

</details>

---

## Symptoms

If you searched for one of these, you are in the right place. Cert Doctor is built to tell you
**which** of the many possible causes is yours:

```
PKIX path building failed
unable to find valid certification path to requested target
certificate verify failed: unable to get local issuer certificate
SELF_SIGNED_CERT_IN_CHAIN
SSL certificate problem: self signed certificate in certificate chain
x509: certificate signed by unknown authority
407 Proxy Authentication Required
```

They are the same complaint in the words of different runtimes, and each runtime keeps its own idea
of whom to trust. The browser works. `curl` works. The application does not. That is not a paradox -
it is several trust stores disagreeing.

| You saw | Usually from | What Cert Doctor asks |
|---|---|---|
| `PKIX path building failed`, `unable to find valid certification path` | Java | every JDK and JRE on the machine, each `cacerts` as its own row |
| `SSL certificate problem: ...` | `curl`, and `git` over HTTPS | every `git` and `curl` it finds, and which store each of them reads |
| `verify error:num=20:unable to get local issuer certificate` | `openssl s_client`, `openssl verify` | every `openssl` on PATH, by the list that openssl was built to read - and whether it has one at all |
| `x509: certificate signed by unknown authority` | programs written in Go | the platform store - the Windows store, or the Linux CA bundle |
| `407 Proxy Authentication Required` | anything going through a proxy | which proxy applies to this URL, and whether it wants credentials |
| `certificate verify failed: unable to get local issuer certificate` | Python, `pip` | every Python on PATH, by the list its `ssl` module trusts, and the `pip` of each by its own rule - this machine's store through truststore from pip 24.2, one CA file before it |
| `certificate verify failed: unable to get local issuer certificate`, `SSL validation failed for ...` | the Azure CLI, `gcloud`, Conda, the AWS CLI | every one on PATH, by the list it brings along or by the file its settings name - none of them asks this machine's store on its own |
| `certificate verify failed: Missing Authority Key Identifier`, `Basic Constraints of CA cert not marked critical` | Python 3.13 and newer | which certificate in the chain breaks which of OpenSSL's strict rules, which Python 3.13 turned on |
| `SELF_SIGNED_CERT_IN_CHAIN` | Node.js, `npm`, `yarn`, `pnpm` | every `node` on PATH, by the list that binary trusts, and every `npm`, `yarn` and `pnpm`, by that node's list or by the one its own settings name - pnpm 12 asks this machine's store instead |

Each of these messages has [its own page on the website](https://certdoctor.donislawdev.com/errors/):
what it means, what causes it, and how Cert Doctor tells you which cause is yours.

---

## Why this exists

A new laptop, a new network, a new VPN or a new container image, and a connection that worked
yesterday fails with one of the messages above. The fix is usually one command. Finding which command
takes an afternoon, because:

- **every runtime has its own trust store.** Java keeps one `cacerts` per installation, and a typical
  developer machine has several JDKs, of which somebody fixed one. Git for Windows carries its own
  bundle. `curl` built with Schannel reads the Windows store and ignores the bundle beside it.
- **the proxy is decided in several places at once.** Environment variables, the Windows settings a
  browser follows and the different ones a service follows, and a PAC script that sends one host past
  the proxy everything else goes through.
- **the network sees two different worlds.** On a VPN one resolver answers with an internal address
  and another with a public one.
- **nobody can tell whose fault it is.** A server that forgot its intermediate certificate works in
  a browser that cached the intermediate from some other site and fails everywhere else.

The knowledge exists - in dozens of "every cause of `PKIX path building failed`" articles. What did
not exist was a tool that checks every cause on the machine in front of you and gives a verdict.

---

## What it checks, layer by layer

| Layer | Question it answers | Example of what it finds |
|---|---|---|
| `L0` Context | which of the 27 environment variables that decide trust and proxying are set | `HTTPS_PROXY` set while `https_proxy` is not - programs disagree about which one counts |
| `L1` Name resolution | what each resolver says, and what your system says | the two views sharing no address at all - what split horizon DNS looks like |
| `L2` Proxy | which proxy this URL really goes through, who decided that, and which programs use it | `git` connecting straight to the server while the Windows settings name a proxy |
| `L3` TCP | which of the resolved addresses accept a connection | refused, unreachable and timed out told apart, per address |
| `L4` TLS | what the server presented, and whether that chain is complete | a server that did not send its intermediate certificate |
| `L5` Trust matrix | which trust stores on this machine accept that chain | one JDK refusing a root that another JDK and the Windows store accept |

**The handshake is completed without verifying it**, on purpose. A chain that fails verification
leaves you with no certificates to look at, and here the evidence is the product.

**The Windows store is asked with every network retrieval switched off.** The address Windows would
fetch a missing certificate from is written into that certificate by the server you are diagnosing,
and Cert Doctor connects only where you pointed it. It tells a public root Windows has simply not
downloaded yet from an authority nobody installed by reading this machine's own copy of Microsoft's
root program list.

**A store that cannot be read says so, with the reason, and never counts as a pass.** A probe that
does not understand what it saw reports `UNKNOWN`. There are exactly four statuses - `PASS`, `WARN`,
`FAIL`, `UNKNOWN` - and `UNKNOWN` always carries why.

---

## What makes it different

Other tools look at the certificate. Cert Doctor looks at **the machine in front of you** and at which
of its runtimes accept that certificate.

It does not compete with these, and links to them on purpose:

- [certigo](https://github.com/square/certigo) - inspects and explains certificates
- [testssl.sh](https://testssl.sh) - audits the TLS configuration of a server
- [tlstools](https://github.com/frdmn/tlstools) - certificate utilities

When the trouble is the server, they tell you more about the server than Cert Doctor does. When the
trouble is that one runtime on your machine disagrees with another, they cannot see it at all.

---

## Using it in CI

Every ending has its own exit code, and `--json` writes a report validated against its schema before
anything is printed:

| Code | Name | Meaning |
|---|---|---|
| `0` | OK | everything that mattered was assessed and passed |
| `1` | RUNTIME | certdoctor itself failed |
| `2` | USAGE | bad invocation syntax or an unknown flag |
| `3` | CONFIG | flags are valid on their own but contradictory or unsatisfiable |
| `4` | DIAGNOSIS | the run succeeded and found at least one failure |
| `5` | INCONCLUSIVE | no failure, but at least one thing could not be assessed |
| `6` | IO | the report could not be written |
| `130` | INTERRUPTED | interrupted by the user |
| `143` | TERMINATED | terminated by the system |

A `WARN` alone does not fail a build. `certdoctor --version` prints the version of the tool and of
every schema it emits, so a log from six months ago still says what produced it.

`--from` turns a saved `--json` report into another format and ends with `0` once it is written,
whatever the report found, so a later step that only makes a page does not fail the build a second
time. The verdict's own code stays in the report as `verdict.exit_code`. On Windows PowerShell 5.1,
save the JSON with `--out` rather than `>`, which writes UTF-16 there.

```yaml
- name: can the build agent reach the registry
  run: certdoctor https://registry.example.com/ --redact --json --out certdoctor.json
```

---

## Tools

Beside the diagnosis, Cert Doctor has small tools for what stands around a connection. Each reads
only what you give it, connects to nothing and changes nothing. `certdoctor tool` lists them, and
the window has them under **Tools** on its bar.

The **certificate decoder** reads a certificate or a whole chain - a `.pem` or `.crt` file, the
output of `openssl s_client -showcerts`, base64 of one certificate or an `x5c` array, or a DER file -
and shows each certificate: who it is for and who issued it, its host names, when it is valid and
how long is left, its key and signature, and the fingerprints you compare elsewhere - SHA-256, the
SHA-1 Windows shows as the thumbprint, and the SPKI pin used for pinning. It says whether the chain
is complete and in order, and warns about an expired certificate, an MD5 or SHA-1 signature, a short
RSA key and a server certificate with no host name in it. A private key pasted along with the
certificates is not read and not shown. It checks nothing against a trust store - the diagnosis
does that for a server.

```bash
certdoctor tool cert --file chain.pem
openssl s_client -showcerts -connect example.com:443 </dev/null | certdoctor tool cert
certdoctor tool cert --json < server.crt
```

A chain has many lines and no single Enter that ends it, so it is piped in or named with `--file`
rather than pasted at a prompt.

The **CSR decoder** reads a certificate signing request - from `openssl req`, from `certreq` on
Windows, from `keytool -certreq`, in PEM, base64 or DER - and shows what it asks for: the subject,
the host names and addresses, the key, the key usage and purposes, and the other extensions and
attributes it carries. It checks that the request's own key verifies its signature, so the request
was not changed after it was signed, and warns about what a public certificate authority will not
issue: no subject alternative name, a host name it cannot issue for - a single label like
`localhost`, an underscore, an address written as a host name, a dot at the end - a common name that
is not one of those names, and a key it does not accept. A private authority may accept what a
public one does not, and each warning says so. A challenge password in the request is reported and
never shown, and a private key pasted with it is not read. The SPKI pin it shows is the one the
certificate decoder shows for the certificate issued for the request, so the two can be matched.

```bash
certdoctor tool csr --file request.csr
openssl req -new -key server.key -subj "/CN=www.example.com" | certdoctor tool csr
certdoctor tool csr --json < request.csr
```

The **NO_PROXY tester** shows which programs go to an address directly and which go through the
proxy under a `NO_PROXY` list. Each program reads the list its own way - `.example.com` covers
`example.com` itself for curl and .NET but only the names under it for Go, and Go never sends
`localhost` to a proxy whatever the list says. The answer groups curl and git, .NET, Go, Python,
requests and pip, and Node.js by what each of them does, says which releases answer which way when
a program changed its rules, and warns when the programs disagree. Java does not read `NO_PROXY`,
and the answer says what it reads instead. Nothing is connected to: the answer comes from each
program's rules, read in its source and checked against the program itself.

```bash
certdoctor tool noproxy                 # paste the list, then the address
printf '%s\n%s\n' "$NO_PROXY" https://api.example.com | certdoctor tool noproxy
certdoctor tool noproxy --file no_proxy.txt --address-file address.txt --json
```

It reads the list first and the address second, one line each. An empty list is a question too:
the answer shows what each program does when `NO_PROXY` is empty or not set. The address is a URL
or a host name with its port, and without a scheme it is read as `https://`.

The **JWT decoder** shows a token's header and claims in the order the token has
them, says when the token was issued, from when it is valid and when it expires, and warns about
what makes libraries disagree: `alg: none`, a stripped or wrongly shaped signature, a name given
twice, padding or standard base64. It never checks the signature - that needs the issuer's key -
and says so every time.

```bash
certdoctor tool jwt                     # paste the token, then press Enter
certdoctor tool jwt --file token.txt
certdoctor tool jwt --json < token.txt
```

A token is never taken as an argument: an argument stays in your shell's history and in the list
of running programs. `Bearer` in front and quotes around it are taken off, and the output says so.
On Linux and macOS the token does not appear while you paste it: the terminal's own line handling
cuts a long line or stops taking keys, so a pasted line is read key by key, and after Enter the
command says how many characters it read. A `NO_PROXY` list and an address are no secrets, so they
are shown as you type them.
Every tool ends with `0` whenever it read its input, whatever it found there, and with `3` when
what it was given is not something it can read.

---

## With an AI assistant

You can ask an AI app on your computer *"Why can git not reach https://git.corp.example?"* and have it
answer from a real diagnosis instead of a guess. Cert Doctor comes with an MCP server - MCP, the Model
Context Protocol, is how such apps use other programs. The assistant runs the diagnosis, reads the
report, shows you the command for the program you use, and checks again after you ran it.

**It is off until you turn it on.** Two steps:

1. **Allow it.** In the window: **Settings**, then **AI assistants**. Or in a terminal:

   ```bash
   certdoctor mcp allow diagnose                          # any address
   certdoctor mcp allow diagnose --only "*.corp.example"   # or only these hosts
   ```

2. **Add Cert Doctor to your app.** The same place in the window copies what the app needs. In a
   terminal, name your app and follow what it prints:

   ```bash
   certdoctor mcp config               # lists the apps
   certdoctor mcp config claude-code
   ```

   It knows Claude Desktop, Claude Code, VS Code, Codex, Gemini CLI, Grok Build, Kimi Code and Qwen
   Code, and prints a general form for any other app. The app has to run on this computer: Cert Doctor
   opens no port, so a chat in the browser cannot reach it.

Then ask. In apps that list prompts there are five to start from, such as "Why does my program not
connect?" and "Write a ticket for my IT department". An assistant can also:

- run several addresses one after another, for all the servers a program needs
- say which programs go through the proxy, and which trust stores refuse the server and why
- compare two reports, after a fix or from two computers
- decode a certificate, a signing request or a token, and test a `NO_PROXY` list, without connecting
- save a report or a text for a ticket, once you give it a folder

**What it may do is yours to decide**, and it counts from the assistant's next question:

| You allow | Command |
|---|---|
| Nothing, which is how it starts | `certdoctor mcp deny` |
| Decoding and reading reports, with no connection | `certdoctor mcp allow read` |
| Diagnoses as well | `certdoctor mcp allow diagnose` |
| Diagnoses, with host names and your account name masked | `certdoctor mcp allow diagnose --redact` |
| Saving new files in one folder of yours, and opening reports in it | `certdoctor mcp allow save --folder <folder>` |

`certdoctor mcp status` shows what is allowed now. Through Cert Doctor an assistant cannot change any
of it, run a repair command or replace a file. An app with a terminal of its own may offer to run the
command for you, and asks by its own rules. **What it reads, it sends to the company
that runs it**, so look at [what a report contains](#your-report-contains-internal-data) first, and use
`--redact` when host names must not leave.

An app starts Cert Doctor with only a few of your environment variables, so proxy settings kept in
variables may be missing. On Windows Cert Doctor reads your account's variables itself. On Linux and
macOS the report says what may be missing, and you can name the variables in the app's settings.

---

## Honest limits

A tool that quietly fails to look at something is worse than one that says what it cannot do.

- **The trust matrix knows nineteen families today** - the platform store on Windows and Linux, Java,
  `git`, `curl`, `openssl`, Node.js, `npm`, `yarn`, `pnpm`, Python and `pip`, the Azure CLI, `gcloud`, Conda and
  the AWS CLI, and .NET, PowerShell 7, Windows PowerShell and WSL distributions on Windows. Docker
  comes next, then Maven and Gradle, apt, and .NET and PowerShell on Linux and macOS. A WSL distribution gets one row, for its CA bundle,
  and only while it is running, because looking into a stopped one would start it. To have the Java,
  Node.js or Python inside it judged, run the Linux Cert Doctor there.
  The rows of npm, yarn and pnpm read this machine's settings and your own,
  not a project's, because which project's they use depends on the directory they are started in.
  yarn 2 and 3, and a pnpm started through Corepack, get a row that says why they were not judged. So
  do an Azure CLI from pip or Homebrew and version 1 of the AWS CLI. The AWS credentials file is never
  opened, because it holds secret keys, so a `ca_bundle` written there is not seen. The `openssl` that
  comes with macOS asks the system when its own file refuses, so a refusal by that file is reported as
  undetermined. A
  Python started through
  an app alias in `WindowsApps` was measured with the Python install manager, not with Python from
  the Microsoft Store. OpenSSL's strict rules are applied as OpenSSL 3 has them, and two of them were measured
  against Python - the rest are read from OpenSSL's source. A family it does not know is not asked,
  and the report lists the families it asked - so a missing row means nobody looked, never that
  nothing is there.
- **On macOS the system keychain is not read yet**, so the platform store has no row there.
- **Container diagnosis is not built.** `--in`, `--image` and `--compare` are accepted and refused
  with a reason. Until they work, copy the binary into the container and run it there.
- **Proxy auto-discovery (WPAD) is performed on Windows only.** There Cert Doctor asks Windows where
  the network's PAC script is, as programs on WinHTTP find it, and says that Edge and Chrome search
  DNS their own way. On macOS, where auto-discovery can be switched on per network service, the
  proxy layer says it could not establish which proxy applies, rather than claiming there is none -
  so a healthy target there ends with exit code 5, not 0.
- **It names an inspection product only when the certificate says so in a way the vendor
  publishes** - today mitmproxy and Cisco Umbrella. Anything else is reported as an authority local to
  this machine, held by some of its stores, with the issuer and the fingerprint. From one connection,
  an inspecting proxy and your own company's certificate authority look identical, and telling
  somebody "you are being intercepted" when they are not is harm, not a cosmetic mistake.
- **No revocation checks.** OCSP and CRL would mean connecting somewhere you did not point it at.
- **Linux has been measured in containers**, not on a desktop distribution.
- **The window exists for three systems** - Windows and Linux on x64, macOS on Apple silicon. On
  Windows or Linux on Arm, use the command line.
- **This is a 0.x release.** The JSON schema will keep moving until 1.0.0, and the report says so in
  its notes.

---

## What it will never do

**Cert Doctor diagnoses. It does not repair.**

It never writes to a trust store, never edits a configuration file, and never runs the commands it
generates. It prints them for you to read and run yourself. This is a deliberate limit, not a missing
feature - a diagnostic tool that quietly modifies trust stores is a tool nobody should grant
administrator rights to.

It also connects only to what you pointed it at - the target URL, the addresses it resolves to, your
configured resolvers and proxies, and the PAC file your machine names or you name with `--pac-url`.
There is no telemetry, no update check and no reporting of any kind.

---

## Your report contains internal data

The report includes internal host names and file system paths, and a path to somebody's home directory
has their account name in it. That is what makes the report useful in a ticket. `--redact` replaces each
host name, and the account name in each path, with a label such as `[host-1]` or `[name-1]`. The rest of
a path stays, because it says which file a program reads.

Credentials are different: proxy user info, authorization headers and cookies are **always** masked,
with or without `--redact`, because a masking that depends on a flag is one forgotten flag away from a
leak.

**Read a report before you paste it somewhere.** Masking is a filter, not a guarantee.

---

## Questions

### Does it change anything on my machine?

No. It reads, connects where you pointed it, and writes only the files you ask for: a report with
`--out`, and with `--save-ca` the certificate of an authority a store on this machine already
trusts. The commands it prints are for you to run, after reading them.

The window keeps its settings in a file called `settings.json` in your user folder -
`AppData\Roaming\fyne\dev.donislaw.certdoctor` on Windows, `~/.config/fyne/dev.donislaw.certdoctor` on
Linux (under `$XDG_CONFIG_HOME` when that is set) and
`~/Library/Preferences/fyne/dev.donislaw.certdoctor` on macOS. It holds what you chose on the
**Settings** tab, the folder you last saved a report to and the size the window was closed at. It holds
no report. The addresses you diagnose are kept only when you turn that on there: the last ten, each
without its path and without a password. **Forget** on the same tab erases the addresses, the last folder
and the size. The `certdoctor` command never reads this file.

Fyne, the toolkit the window is built with, creates that folder when the window starts, and an empty one
of the same name in your user cache folder. Delete both when you remove the window.

What you allow AI assistants is in a file of its own, `.certdoctor/assistants.json` in your home folder. It
is written when you change that on the **Settings** tab or with `certdoctor mcp allow` and
`certdoctor mcp deny`, and never by an assistant. Delete the folder and nothing is allowed again.

The folder window that Choose opens belongs to your system, and the system may remember things about
it. Windows, for one, notes the last folder and the size of that window for every program, in the
registry. Cert Doctor neither reads nor writes that note.

### Why not just `openssl s_client` or `curl -v`?

Both answer for themselves. `openssl s_client` tells you what OpenSSL's store thinks, and the Java
service that fails does not use that store. Cert Doctor asks every store it can find the same
question about the same chain, and the answer is usually that they disagree.

### Will it tell me my company is intercepting my traffic?

Only when the certificate names a product it recognises. Otherwise it says who signed the certificate
and how many stores on your machine trust that authority - which is exactly what your own company's
certificate authority looks like too.

### Does it need administrator rights?

No. It runs as whoever started it, and the report records which rights it ran with, because what a
store looks like can depend on them. A printed fix says when running it needs administrator or root
rights. Only the Windows installer asks for them, because it writes to `C:\Program Files` and to the
system `PATH`.

### Is it free? Can I use it at work?

Yes to both. It is GPL-3.0 and costs nothing. The reports you generate belong to you.

---

## Found a case it gets wrong?

That is the most useful issue you can open. Attach the report made with `--redact --json`, say what
the right answer was, and name the runtime that disagreed - the
[Wrong answer form](https://github.com/donislawdev/certdoctor/issues/new?template=wrong_answer.yml)
asks for each of them. Security problems go through [SECURITY.md](SECURITY.md) instead.

---

## License

Copyright (C) 2026 DonislawDev. The project is built with an AI-assisted workflow.

Released under the GNU General Public License, version 3. The full text is in [LICENSE](LICENSE). The
binary also contains code by others - the Go runtime, five modules behind the PAC evaluator and, on
Windows, a sixth that reads your account's variables - and their notices are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). `certdoctor --license` prints
both from the binary. The window contains more - Fyne and the libraries it draws with, the Inter
typeface, and on Windows the Mesa software renderer next to it - and its notices are in
[THIRD-PARTY-NOTICES-GUI.md](THIRD-PARTY-NOTICES-GUI.md).

Reports and any other output you generate with Cert Doctor belong to you and are not derivative works
of this program.

---

If it saves you an afternoon, a star helps the next person find it - and you can
[support the project](https://donislawdev.com/support/).

<sub>Keywords: PKIX path building failed · unable to find valid certification path to requested target ·
certificate verify failed unable to get local issuer certificate · x509 certificate signed by unknown
authority · SSL certificate problem self signed certificate in certificate chain · corporate proxy
certificate error · TLS inspection troubleshooting · keytool import certificate into cacerts · which
JDK cacerts · git SSL certificate problem Windows · PAC file test · 407 Proxy Authentication
Required</sub>
