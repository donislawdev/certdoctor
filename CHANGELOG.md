# Changelog

All notable changes to Cert Doctor that a user would notice when running the program.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file records only what a person would notice by running the program. Internal structure, guards, CI and measurements are kept in a separate technical changelog that is not part of this repository, so nothing here should be read as the whole story of a change.

## [Unreleased]

### Added

- **AI assistants can use Cert Doctor.** `certdoctor mcp` is an MCP server for Claude, VS Code with
  Copilot, Codex, Gemini and other apps on your computer: they can run a diagnosis, read the report,
  show you the command for your program, check again afterwards, compare reports and decode
  certificates and tokens. It is off until you turn it on, with `certdoctor mcp allow` or under
  **AI assistants** on the **Settings** tab. There you also choose the hosts, whether names are masked and
  the one folder where they may save. `certdoctor mcp config` prints what to add to your app.
- A new icon: the seal of a certificate with a bean on it, under a bandage.
- The window has a **Settings** tab: the language, the size of the text, whether the window opens at
  the size you left it, what every diagnosis starts with (the PAC script, the time limits and
  masking) and the folder suggested for reports. A change applies at once. These settings belong to
  the window - the `certdoctor` command does not read them.
- The window speaks Polish as well as English, and starts in the language of your system when it is
  one of the two. Reports and the answers of the tools stay in English.
- **Run again** in the window says what changed since the run before: whether the result is another
  one, how many trust stores now trust the server and how many no longer do. **What changed**, above
  the layers, lists every difference with the answer then and the answer now. When nothing changed,
  the window says so. It compares runs of the same address with the same options and keeps the
  earlier report in memory only. On Windows the window reads your account's environment variables
  again before every diagnosis, so a fix made with `setx` shows without opening the window again.
- `--format ticket` writes a short text to paste into a ticket or an e-mail: the verdict, the layers
  that did not pass and the certificates the server sent, with their dates. It leaves out the trust
  stores, the proxy settings and the environment variables of your machine, and says so. In the
  window, **Copy for a ticket** beside the verdict puts the same text on the clipboard. The other
  formats have not changed.
- The window can suggest the last ten addresses you diagnosed. This is off until you turn it on, it
  keeps no path and no password, and **Forget** in Settings erases the list.
- The proxy layer has a row for every program that has to reach the server: git, curl, Node.js, npm,
  Yarn, pnpm, Python, pip, the Azure CLI, gcloud, Conda, the AWS CLI, Java, and on Windows both
  PowerShells. It says whether the program goes through the proxy to this address or straight to the
  server, and which setting or variable decides that. A program that goes past a proxy this machine
  names gets the command that sends it through, or a sentence that says why there is none. No program
  is started to find this out. In the window the rows are in a card called "Programs and the proxy".
- The trust matrix has a row for every `openssl` on PATH. It says which list that `openssl` really
  reads, which can be another one than your `curl` or Python reads, and whether the list trusts the
  server. When it does not, the row prints the command that adds the certificate to that file. An
  OpenSSL installed on its own on Windows usually has no list and refuses every server. Its row says
  so and how to make it use the Windows stores, and it does not change the exit code.
- When a program goes past the proxy, the proxy layer now ends in `WARN` where it ended in `PASS`,
  and names the program. The exit code has not changed. The JSON report has the rows as
  `program_route`, and its schema is 2.9.
- The trust matrix has a row for every Azure CLI, Google Cloud CLI (`gcloud`), Conda and AWS CLI
  version 2 on PATH. Each of them brings a list of authorities of its own and does not ask this
  machine's store, so a company root installed in Windows or Linux does not reach them. The row says
  which file the program reads and which setting chose it, and its command adds the certificate to
  that file. None of these programs is started. An Azure CLI from pip or Homebrew, and version 1 of
  the AWS CLI, get a row that says why they were not judged.
- The Azure CLI with `AZURE_CLI_DISABLE_CONNECTION_VERIFICATION`, gcloud with
  `auth/disable_ssl_validation` and Conda with `ssl_verify: false` are named as programs that check no
  certificate.
- The list of environment variables has three more: `AZURE_CLI_DISABLE_CONNECTION_VERIFICATION`,
  `CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION` and `CONDA_SSL_VERIFY`.

### Fixed

- On a Mac with a screen that is not Retina, the small icon of Cert Doctor in a Finder list was
  coloured noise. It is now the icon.
- On Windows the icon in the window's title bar and on the task bar was a large picture scaled down
  and had ragged edges. It is now drawn for the size it is shown at.
- One damaged entry in a certificate bundle could hide every certificate below it - an entry with
  nothing between its BEGIN and END lines and a note after END, for example. The trust matrix then
  said that a store did not trust a server it does trust, and the certificate and CSR decoders left
  out what stood below. Everything below such an entry is now read.
- When Cert Doctor could not read a line of `.yarnrc`, `.yarnrc.yml` or pnpm's `config.yaml`, the
  report quoted that line, which could show a token written on it. The report now gives only the
  line's number. If you shared a report made by 0.4.0 that quotes such a line, look at what it shows.
- When Cert Doctor could not finish asking one program, the trust matrix left out the programs it asks
  together with it: `pip` with `python`, `npm`, `yarn` and `pnpm` with `node`. The report then looked
  like one of a machine without them. Each now has a row that says it could not be asked. The same goes
  for a single Python that did not answer in time: its row now says that nothing is known of its `pip`.
- A certificate issued for an IP address was shown as presenting no name at all. The report and the
  window now say that it has no DNS names. An empty name in a certificate now shows as
  "(an empty name)" instead of leaving no trace.

## [0.4.0] - 2026-12-23

The trust matrix now covers .NET, PowerShell, npm, yarn, pnpm and WSL distributions, the top line
names more causes in plain words, and `--save-ca` fills in the fix commands for you.

### Added

- `--save-ca <file>` saves the certificate of an authority that a trust store on this machine
  already trusts, such as a company root in the Windows store, to the file you name. The fix
  commands for the stores that refuse the chain then carry that file's path instead of
  `<certificate.pem>`. A certificate the server sent is never saved, and when no store trusts the
  chain, nothing is saved and the run says why. In the window, "Save the authority's
  certificate..." above the list of trust stores does the same.
- In the window, the trust layer has a "Commands to run" card with every fix command once, in two
  lists: to run as yourself and to run as administrator. Each list has one Copy.
- On Windows, the trust matrix has a row for every `dotnet`, PowerShell 7 (`pwsh`) and Windows
  PowerShell (`powershell`) on PATH. These programs trust what your account's Windows store trusts,
  so each row gives that store's answer and points at its command.
- The trust matrix has a row for every `npm`, `yarn` and `pnpm` on PATH. One with no list of its own
  trusts what the node it runs on trusts, or, for pnpm 12, what this machine's store trusts. One
  given a list, for example by `cafile`, is judged by that list, and its row has the command that
  adds the certificate to the file. A release or a configuration Cert Doctor cannot judge, such as
  npm older than 8, yarn 2 and 3 or a pnpm started through Corepack, gets a row that says why.
- On Windows, the trust matrix has a `wsl` row for every WSL distribution, because a distribution
  takes nothing from the Windows stores. A row that refuses gives one line to run in Windows,
  without administrator rights, and the certificate stays after the distribution updates its own. A
  distribution that is not running is not started, and its row asks you to start it.
- The trust matrix names a program that is set to accept whatever certificate a server sends,
  because it connects through a forged server too: git with `GIT_SSL_NO_VERIFY` or
  `http.sslVerify`, node with `NODE_TLS_REJECT_UNAUTHORIZED=0`, pip with a trusted host, npm, yarn
  and pnpm with strict SSL switched off, and curl with `insecure` in its configuration file. The row
  names the setting and the file it is in.
- The environment layer also reports `GIT_SSL_NO_VERIFY` and `PIP_TRUSTED_HOST`.

### Changed

- For the same server, the exit code can differ from 0.3.0:
  - `4` instead of `0` when a program that is new in the trust matrix refuses the server, for
    example a WSL distribution without your company's root
  - `0` instead of `5` on a Windows machine with automatic proxy detection switched on, because the
    detection is now performed
  - `5` instead of `4` when the connection is closed during the TLS handshake without a TLS alert,
    or when the server refuses everything Cert Doctor can offer. Neither proves the server is at
    fault
  - `4` instead of `5` when the server's certificate is outside its validity dates and no trust
    store could be judged
  - `4` when a server using TLS 1.3 turns Cert Doctor away for having no client certificate, which
    0.3.0 did not notice
  - `0` instead of `4` when the server's only fault is that it accepts nothing newer than an old
    cipher suite such as 3DES, which is now a warning
  - `5` on a Mac whose PAC script is at an https:// address
- On Windows with automatic proxy detection switched on, Cert Doctor asks Windows where the
  network's proxy auto-configuration (PAC) script is, then fetches and runs that script like one
  named in the settings. When Windows finds no script, the layer passes. When the script it finds
  and one named in the settings send the target different ways, the layer warns and says which one
  wins.
- An expired or not yet valid certificate is named in the top line with its date and this machine's
  clock beside it, for example "The server's certificate CN=example.com expired on 2026-11-30 - this
  machine's clock reads 2026-12-01 (UTC)". An expired certificate sent besides the server's own is a
  warning.
- A certificate that ends soon is a warning, with its end date and the days left. Soon means less
  than a quarter of its validity is left, and never earlier than 30 days before its end.
- A server that asks for a client certificate is named. When it refuses to go on without one, the
  TLS layer fails and the top line names up to two of the authorities it accepts. When it goes on
  without one, that is a warning, because it may still refuse the request itself.
- A server that speaks only TLS 1.0 or 1.1, or accepts only an old cipher suite, is now named rather
  than reported as a handshake that did not complete. TLS 1.0, TLS 1.1 and RC4 fail. Another old
  suite is a warning, because programs written in Go leave it out while other clients may connect.
- An https:// address whose port answers with something other than TLS is now named. When the
  answer looks like plain HTTP, the top line says the URL may need http:// or another port.
- A server that accepts the connection and then sends nothing is now told apart from one that
  refuses. The top line says how long Cert Doctor waited, and that a server that is stuck and a
  firewall that drops the handshake look the same from here.
- The TCP layer says how the addresses that did not connect failed - no route, no answer, refused
  or reset - and whether they are IPv4 or IPv6, so a machine without IPv6 is no longer described
  like a server nobody can reach. An address that stays silent beside one that connected is a
  warning, because a program that tries addresses in turn waits on it.
- When the target is an http:// address, the top line says that no TLS handshake was attempted and
  to give the https:// address. When the target is an IP address that does not accept a connection,
  the report no longer speaks of a name that resolved to it.
- The top line counts the layers that had nothing to check apart from those that could not be
  assessed.
- Every trust store that refuses the chain says why on its own line. Stores of one runtime that
  give the same answer for the same reason are listed under one line in the terminal, markdown and
  HTML reports. The JSON report still has one entry per store.
- A node or pip that checks no certificate is no longer judged by its own list, because it would
  connect anyway, so a refusal there no longer fails the trust layer.
- A program the trust layer starts that does not end in time no longer keeps the whole run waiting.
  Its row says it was not assessed.
- The NO_PROXY tester answers for curl and git by the release of libcurl they use. From libcurl 8.24
  the entries `0.0.0.0/0` and `::/0` cover every address, while in 8.18 to 8.23 such an entry covers
  only the address written in it.
- A PAC script at an https:// address is checked against the roots this machine trusts without
  downloading anything. Before, Windows could fetch a missing certificate from an address written in
  the script server's certificate. When that certificate is refused, the proxy layer says why. On
  macOS such a script is not fetched for now, and the proxy layer says so.
- In the window, Choose opens your system's own folder window when you save a file. On a Linux
  desktop without one (it needs `xdg-desktop-portal`), the plainer window from earlier versions
  opens instead.
- The window shows what each finding rests on, as the terminal does: the addresses a lookup
  returned, the TLS version and cipher suite, every certificate the server presented, and the notes
  on what a row does not settle. The environment variables nobody set are one paragraph of names.
- The terminal report leaves a blank line between layers, and its closing notes are shorter.
- The JSON report's schema version is 2.8. A trust store row has `verification_off`, which is null,
  or the `setting` that switches the program's certificate check off and the `file` it is set in. A
  PAC script found by automatic detection has `wpad_dhcp` or `wpad_dns` in `named_by`. A TLS row
  that did not complete carries the version, cipher suite and certificates when
  `client_certificate_requested` is true.

### Fixed

- `--redact` now hides the account name in file paths, such as the one after `C:\Users\`, `/home/`
  or `/Users/`, in every format. Until now a redacted report still showed it. The rest of the path
  stays, because it says which file a program reads.
- On Windows, checking the pip of a Python no longer makes that Python start `cmd.exe`, which first
  runs whatever is set up to run with every Command Prompt. Python 3.10 and 3.11 did it every time.
- Checking a Java trust store no longer leaves a folder, such as `hsperfdata_` and your account
  name, in the temporary directory.
- `certdoctor tool jwt`, `cert`, `csr` and `noproxy` read a file or piped text that starts with a
  byte order mark, which Windows PowerShell 5.1 writes with `Out-File -Encoding utf8`. A certificate
  or a request saved as UTF-16 is named as UTF-16 text instead of "not a certificate".
- On Fedora 44, the rows of `curl` and `git` follow the system's store again. Both said they could
  not be assessed.
- On Windows, the row of a git set to use Schannel takes the answer of your account's Windows store
  and its command. It used to say only that another row answers.
- `certdoctor tool cert --json` shows a byte that is not text, in an address a certificate names,
  the way the terminal shows it.

## [0.3.0] - 2026-11-18

### Added

- A CSR decoder: `certdoctor tool csr`, and **CSR decoder** under Tools in the window. It shows what
  a certificate signing request asks for, checks that its signature is intact, and warns about what
  a public certificate authority will not issue - no subject alternative name, a host name such as
  `localhost` or an address written as a host name, a common name outside those names, a key it
  does not accept. A challenge password in the request is reported and never shown. Requests from
  `openssl req`, `keytool -certreq` and Windows `certreq` are read, and the attributes Windows adds
  to a request are named. A CMC request, which `certreq` writes for `RequestType = CMC`, is named as
  one, with the setting that makes `certreq` write a request the decoder reads.

### Changed

- The certificate decoder sends a certificate signing request to the CSR decoder instead of saying
  only that it holds no certificate, and names a signature algorithm it does not know by its
  identifier instead of `0`.
- The NO_PROXY tester in the window can be run with an empty list. The answer shows what each
  program does when `NO_PROXY` is empty or not set - Go, for one, never sends `localhost` to a
  proxy.
- On Linux and macOS, the NO_PROXY tester shows the list and the address as you paste or type them
  at a terminal. A token pasted into the JWT decoder still stays hidden.
- On Windows and Linux, one notch of the mouse wheel scrolls the window by three lines of text, as
  other programs do, instead of by about one. On macOS the wheel works as before.
- The JSON report is now schema 2.5. A PAC script row can say `evaluator_failed`: the process that
  runs the script stopped before it answered, and the row shows its exit code.

### Fixed

- The certificate decoder no longer spends many seconds on a certificate with an RSA key far larger
  than any in use. A signature made with an RSA key of more than 16384 bits is not checked, as
  OpenSSL does not check one either.
- In the window, the answer of a tool no longer waits below the bottom edge after you press Decode
  or Test. When the answer does not fit in view, the page scrolls so that the answer starts at the
  top. An answer that fits leaves the page where it was.
- On Windows, the window no longer loads a system library such as `opengl32.dll` from a file of the
  same name placed next to `certdoctor-gui.exe`, for example in a downloads folder. It takes those
  libraries from the Windows system folder only.
- On Windows, a git that uses Schannel with `http.schannelUseSSLCAInfo` turned on is now checked
  against the CA file it actually reads. Before, its row sent you to the Windows store, which that
  git does not use. If git cannot use the file at all - larger than 1 MiB, or with a damaged
  certificate in it - the row says so.
- A PAC file that asks for a huge amount of memory in one step, such as `"x".repeat(1e10)`, no longer
  ends Cert Doctor without a report. The script now runs in a separate process. If that process runs
  out of memory or time, only it stops, and the report says the script was stopped.

## [0.2.0] - 2026-11-14

The first release, so there is no earlier version to compare it with. What the program does, and what it does not do yet, is in the [README](README.md).
