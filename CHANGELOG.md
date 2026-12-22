# Changelog

All notable changes to Cert Doctor that a user would notice when running the program.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file records only what a person would notice by running the program. Internal structure, guards, CI and measurements are kept in a separate technical changelog that is not part of this repository, so nothing here should be read as the whole story of a change.

## [Unreleased]

### Added

- `--save-ca <file>` saves the certificate of an authority that a trust store on this machine
  already trusts, for example a company root in the Windows store, to the file you name. The fix
  commands for the stores that refuse the chain then carry that file's full path instead of
  `<certificate.pem>`, and keytool a name made from the authority and its fingerprint, such as
  `corp-root-ca-3f2a1b9c`, instead of `<alias>`. Cert Doctor never saves a certificate the server
  sent. When no store trusts the chain, nothing is saved and the run says why. An existing file is
  replaced only when it is itself one certificate, and a path the fix commands could not carry
  safely, the report's own `--out` file, or a file a trust variable names is refused before the
  first connection, with exit code `3`. A file that cannot be written ends the run with exit code
  `6`.
- In the window, a report whose fix commands still need `<certificate.pem>` has "Save the
  authority's certificate..." above the list of trust stores, when a store on this machine already
  trusts the chain. It asks for a folder and a name, runs the diagnosis again with the same
  options, shows the time against the limit with Cancel, and then shows the new report, with the
  saved file's path above the list of trust stores and in the commands. When nothing was saved, the
  dialog says why and the report stays as it was.
- In the window, the trust layer has a "Commands to run" card after the list of trust stores. It
  shows every fix command the stores give, each once, in two lists: to run as yourself and to run
  as administrator. Each list has one Copy for all of its lines, and the stores' notes on those
  commands under it, such as which line is for the Command Prompt.
- The trust matrix names a program that is set up to accept whatever certificate a server sends,
  because such a program connects through a forged server too: git with `GIT_SSL_NO_VERIFY` set or
  `http.sslVerify` set to false, node with `NODE_TLS_REJECT_UNAUTHORIZED=0`, pip with a
  `trusted-host` entry or `PIP_TRUSTED_HOST` that covers the target, and curl with `insecure` in
  its configuration file. Its row says "checks no certificate", names the setting and the file it
  is in, and has no fix command. The trust layer warns and counts these programs apart from the
  stores. When nothing failed, the top line names the first of them after "Everything assessed
  passed, but". A warning does not change the exit code.
- The environment layer also reports `GIT_SSL_NO_VERIFY` and `PIP_TRUSTED_HOST`, so it lists 27
  variables.
- On Windows, the trust matrix has a row for every `dotnet`, PowerShell 7 (`pwsh`) and Windows
  PowerShell (`powershell`) on PATH, which answers whether `Invoke-WebRequest` and other .NET
  programs will trust the server. These programs trust what your account's Windows store trusts,
  so each row gives the answer of that store's row and points at its command. Unlike curl on
  Windows, they do not check whether a certificate was revoked.
- The trust matrix has a row for every `npm` on PATH. An npm with no list of its own trusts what
  the node it runs on trusts, so its row gives that node's answer and points at its command. An npm
  given a list of its own, by `cafile` or by `ca` in an `.npmrc` file, trusts that list alone,
  `NODE_EXTRA_CA_CERTS` and `NODE_USE_SYSTEM_CA` left out, so its row judges that list, and for
  `cafile` gives the command that appends the certificate to that file. `strict-ssl` set to false
  is named as a program that checks no certificate. Cert Doctor reads npm's configuration as npm 8
  and later read it - npm's defaults, the `npmrc` inside npm, the global `npmrc`, your `.npmrc`
  and the `npm_config_` variables. A project's own `.npmrc` is not read, because which one npm
  uses depends on the directory it is started in. An npm older than 8, a `ca` set in an
  `npm_config_ca` variable, or a configuration Cert Doctor cannot read the way npm would gives a
  row that says why it was not judged.
- The trust matrix has a row for every `yarn` and `pnpm` on PATH too. Yarn 1 and 4 and pnpm 8 to 11
  trust what the node they run on trusts, so without a list of their own their row gives that node's
  answer and points at its command. pnpm 12 is a program of its own that trusts this machine's store,
  so its row points there, and the certificates `NODE_EXTRA_CA_CERTS` names still count for it. One
  given a list - `cafile` or `ca` for yarn 1 and pnpm, `httpsCaFilePath` for yarn 4 - is judged by
  that list, and for a file its row gives the command that appends the certificate to it.
  `strict-ssl` or `enableStrictSsl` set to false is named as a program that checks no certificate.
  Each release is read by its own rules, because they differ: yarn 4 reads no `.npmrc`, and yarn 1
  ignores `strict-ssl=false` there. Cert Doctor reads which version it is from the installed files
  and never starts yarn or pnpm. Yarn 2 and 3, and a pnpm started through Corepack, which starts
  the version each project names, get a row that says why they were not judged. A yarn started
  through Corepack is judged when nothing set on this machine would make its versions differ.
- pnpm 12 refuses a server whose own certificate says it is a certificate authority, as a
  self-signed certificate made for a development server often does, whatever list it is given. Its
  row names that rule and gives no command, because no certificate added to a store would help.
- On Windows, the trust matrix has a `wsl` row for every WSL distribution, which answers whether
  `curl`, `git` and other programs that read the distribution's own CA bundle will trust the server.
  A distribution takes nothing from the Windows stores, so a company root installed in Windows does
  not reach it. A row that refuses gives one line to run in Windows, in the Command Prompt or in
  PowerShell, with no administrator rights: it adds the certificate to the distribution's bundle and
  leaves a copy in the folder that bundle is rebuilt from, so an update of the distribution's
  certificates keeps it. A distribution that is not running is not started: its row says so, and
  asks you to start it and run Cert Doctor again. Docker Desktop's own distributions have no row.

### Changed

- A program the trust layer starts that does not end when its time runs out - one stuck on a
  network drive, or an app alias waiting on an install - no longer keeps the whole run waiting.
  Cert Doctor stops waiting for it 3 seconds after its time limit, and that program's family is
  reported as not assessed, saying it was still waiting.
- A server that closes the connection during the TLS handshake, without a TLS alert, is now
  reported as undetermined (exit code 5) rather than failed (exit code 4), and the top line says
  the connection was closed during the handshake and that running the diagnosis again may get
  further. Until now it was blamed on the server, although a network device or a busy server
  drops a connection the same way.
- A node or pip that checks no certificate is no longer judged by its own list, so a refusal there
  no longer fails the trust layer - that program would connect anyway. A git that checks none is
  no longer counted as a store that could not be assessed, so when it is the only program found,
  the run ends with exit code 0 rather than 5.
- The NO_PROXY tester answers for curl and git by the release of libcurl they use. From libcurl 8.24
  the entries `0.0.0.0/0` and `::/0` cover every address, while in 8.18 to 8.23 such an entry
  covers only the address written in it. Until now the tester had one answer, for 8.23.0.
- In the window, Choose opens your system's own folder window when you save a file: File
  Explorer's on Windows, the usual open panel on macOS, and your desktop's on Linux. It starts in
  the folder already typed, and the save dialog says it is waiting for your choice. On a Linux
  desktop that offers no such window (it needs `xdg-desktop-portal`), the plainer one from earlier
  versions opens instead.
- The top line counts the layers that had nothing to check apart from those that could not be
  assessed, for example "1 of 6 diagnostic layers could not be assessed, and 3 had nothing to
  check." A layer has nothing to check when the target is an IP address and there is no name to
  look up, when the target is an http:// address and there is no TLS to look at, or when nothing
  connected for it to examine. The exit code does not change.
- When the target is an http:// address, the top line says that no TLS handshake was attempted and
  to give the https:// address, instead of only "Everything assessed passed".
- When the target is an IP address that does not accept a connection, the TCP layer and the top
  line say "the address given as the target did not accept a connection" instead of speaking of a
  name that resolved to it.
- The trust stores of one runtime that give the same answer for the same reason are listed under
  one line in the terminal, markdown and HTML reports, for example "each of 8 java stores does NOT
  trust the presented chain". Beneath it each store has its path, its anchor count and its own
  command, and what the commands share - the rights they need, what to replace and the note - is
  said once. When every store's command is the same line, as for the two git programs of one
  installation, it is printed once. The JSON report still has one entry per store.
- The terminal report leaves a blank line between layers.
- The notes at the end of the terminal, markdown and HTML reports leave out the two that are about
  fields only the JSON report has - the schema version and whether this is a container. Both are
  still in the JSON report.
- In the window, the verdict's status and the run's details - exit code, time, rights and
  platform - share one line above the sentence, so a layer's page starts higher. The trust stores
  that hold the signer, and those that do not, are listed as one paragraph each.
- A server that speaks only TLS 1.0 or 1.1, or accepts only an old cipher suite, is now named
  rather than reported as a handshake that did not complete. When the first handshake is refused
  before any certificate arrives, Cert Doctor tries once more offering TLS 1.0 and every older
  cipher suite it can speak, and says what the server agreed to. TLS 1.0, TLS 1.1 and RC4 fail,
  because RFC 8996 and RFC 7465 forbid them. Another old suite, such as 3DES or RSA key exchange,
  is a warning, because programs written in Go leave it out while other clients may still connect.
  The certificates from that handshake are judged by the trust matrix as usual.
- An https:// address whose port answers with something other than TLS is now named. The top line
  says so, and when the answer looks like plain HTTP it says the URL may need http:// or another
  port, for example "1 of 1 address(es) answered the TLS handshake on port 8080 with something that
  is not TLS and looks like plain HTTP". Until now it said only that no handshake completed. The
  exit code stays 4.
- A server that accepts the connection and then sends nothing is now told apart from one that
  refuses. The top line says how long Cert Doctor waited, and that a server that is stuck and a
  firewall that drops the handshake look the same from here. The exit code stays 4.
- A server that refuses both offers before sending a certificate is now reported as undetermined
  (exit code 5) rather than failed (exit code 4): it may want a cipher suite Cert Doctor cannot
  speak, such as finite-field Diffie-Hellman, which other clients connect with.
- The window shows what each finding rests on, under its sentence, as the terminal does: the
  addresses each name lookup returned and how long it took, the port of each connection, the TLS
  version, cipher suite and protocol each address agreed, and every certificate the server
  presented - subject, host names, issuer, validity dates and SHA-256 fingerprint. Under who signed
  the certificate it lists the trust stores that hold that signer and those that do not, with the
  note on what that does not settle. Under a proxy setting, a PAC script or a proxy asked about
  sign-in it shows the notes on what that row does not settle - the reason the proxy layer can come
  out undetermined.
- The environment variables nobody set are listed in the window as one paragraph of names, so a
  variable that is set stands out instead of being one row among two dozen.
- When the server's certificate has expired or is not valid yet, the top line names the
  certificate and the date and gives this machine's clock beside it, for example "The server's
  certificate CN=example.com expired on 2026-11-30 - this machine's clock reads 2026-12-01 (UTC)".
  A certificate that is not valid yet adds that a clock behind the real date is the usual cause.
  The TLS layer now fails over such a certificate, so a run where no trust store could be judged
  ends with exit code 4 rather than 5.
- When the server sends a certificate besides its own that has expired, the TLS layer warns and
  names it. When every trust store that refuses the chain refuses it for that date, the top line
  says which certificate it is.
- A certificate the server sent that ends soon is a warning in the TLS layer, with its end date and
  the days left. Soon means less than a quarter of its validity is left, and never earlier than 30
  days before its end, so a short-lived certificate that renews on schedule does not warn. A
  warning does not change the exit code.
- When nothing failed, the top line names a certificate that ends soon and gives its end date, for
  example "Everything assessed passed, but the server's certificate CN=example.com expires on
  2026-12-11, in 10 days, with less than a quarter of its validity left - after that date clients
  refuse it". It gives way when the top line already has something else to say - a proxy that
  wants credentials, a handshake that could not be judged, or this system's own trust store unable
  to judge the chain - and when the TLS layer has another warning to give.
- The TCP layer says how the addresses that did not connect failed - no route, no answer before
  the deadline, refused or reset - and which address family they are, so a machine without IPv6
  is no longer described like a server nobody can reach. When nothing connected, the top line
  says the same, with the usual cause where the outcomes point at one, for example "the network
  reported no route to any of them, all IPv6 - the usual cause is that this machine has no IPv6
  connectivity".
- An address that does not answer at all, beside one that accepted the connection, is a warning
  in the TCP layer, because a program that tries addresses one after another waits on it for its
  whole timeout. When nothing failed, the top line says so after "Everything assessed passed,
  but". A missing route or a refusal beside a working address stays a pass, because programs move
  on from those at once. A warning does not change the exit code.
- Every trust store that refuses the chain says why on its own line, for example that a certificate
  in the path is past its validity. Until now the reason was only in the JSON output.
- A server that asks for a client certificate and turns Cert Doctor away for not sending one now
  fails the TLS layer, and the top line says why, naming up to two of the authorities the server
  accepts and how many more it named. Until now such a server was reported as a handshake that did
  not complete, or, with TLS 1.3, not reported at all. The TLS version, cipher suite and
  certificates the server sent before it refused are still shown, and the trust matrix judges them
  as usual.
- With TLS 1.3 a server refuses only after the handshake, so when the server asked for a client
  certificate Cert Doctor waits once more on the same connection - twice as long as the handshake
  took, at least a quarter of a second - without sending anything.
- A server that asks for a client certificate and completes the handshake without one is a
  warning in the TLS layer, because it may still refuse the request itself - some servers, nginx
  among them, answer it with an HTTP error. When nothing failed, the top line says so after
  "Everything assessed passed, but". A warning does not change the exit code.
- On Windows with automatic proxy detection switched on, Cert Doctor now asks Windows where the
  network's proxy auto-configuration (PAC) script is - first in the DHCP lease, then by asking DNS
  for wpad, as programs on WinHTTP find it - and fetches and runs that script like one named in
  the settings. Until now the proxy layer said it had not performed the discovery, so on an
  ordinary Windows machine it came out undetermined and a healthy target ended with exit code 5.
  When Windows finds no script, the layer passes, and notes that Edge and Chrome search DNS their
  own way and that programs asking the WinHTTP service get the answer it remembers for the network.
- When the script found that way and one named in the settings send the target different ways,
  the proxy layer warns and says which one wins: programs on WinHTTP, Edge and Chrome use the found
  one, and the named one only when discovery finds nothing or its script cannot be fetched. When
  DisableWpad is set on the machine, the script's row says programs on WinHTTP do not use it.
- The JSON report's schema version is 2.8. A PAC script found by automatic discovery has
  `wpad_dhcp` or `wpad_dns` among the places in `named_by`. A TLS row that did not complete now
  carries the version, cipher suite and certificates when `client_certificate_requested` is true,
  because the server refused only after it had sent them. A trust store row has
  `verification_off`, which is null, or the `setting` that switches the program's certificate check
  off and the `file` it is set in - empty when an environment variable or git's command line sets
  it.
- A proxy auto-configuration (PAC) script at an https:// address is now checked against the roots
  this machine trusts, read by Cert Doctor itself, rather than by the system's own check. On
  Windows that check could download a missing certificate from an address written into the
  script server's certificate, so Cert Doctor connected somewhere nobody asked it to. A script
  server that leaves out a certificate between its own and the root is now refused, because Cert
  Doctor does not download a missing certificate.
- When the certificate of a PAC script's server is refused, the proxy layer now says why: the
  certificate is for another name, is outside its validity period by this machine's clock, or no
  root this machine trusts leads to it. Until now it said only that the script could not be
  fetched.
- On macOS a PAC script at an https:// address is not fetched for now, and the proxy layer says
  so and comes out undetermined. A script at an http:// address is fetched as before.

### Fixed

- `--redact` now hides the account name in file paths, such as the one after `C:\Users\`, `/home/`
  or `/Users/`, in every format. Until now a redacted report still showed it, for example in the
  path of a trust store or a configuration file. The rest of the path stays, because it says which
  file a program reads, and the help, the window and the website now say so.
- `certdoctor tool jwt`, `cert`, `csr` and `noproxy` read a file or piped text that starts with a
  byte order mark. Windows PowerShell 5.1 writes one with `Out-File -Encoding utf8`, and the tools
  refused such a file. A certificate or a request saved as UTF-16, which `>` writes there, is now
  named as UTF-16 text instead of "not a certificate".
- On Fedora, the rows of `curl` and `git` from Fedora's own packages follow the system's store
  again. Fedora 44 no longer has the older name of its certificate file, and both rows said they
  could not be assessed.
- The `npm` row works for an npm that names its node by release, such as `/usr/bin/node-22` in
  Fedora's package.
- On Windows, the row of a git set to use Schannel now takes the answer of this account's Windows
  store, and its command, the way the `curl` rows do. It used to say only that another row answers.
- On Windows, checking the pip of a Python no longer makes that Python start `cmd.exe`. Python 3.10
  and 3.11 did it every time and later releases now and then, to read the version of Windows, and
  `cmd.exe` first runs whatever is set up to run with every Command Prompt.
- Checking a Java trust store no longer leaves a folder in the temporary directory. The `keytool`
  Cert Doctor runs made one there, named `hsperfdata_` and your account name, or
  `.com_ibm_tools_attach` with IBM Semeru.
- `certdoctor tool cert --json` shows a byte that is not text, in an address a certificate names for
  its issuer, OCSP or revocation list, the way the terminal shows it. It used to put a replacement
  character there, so the two gave different addresses for one certificate.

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
