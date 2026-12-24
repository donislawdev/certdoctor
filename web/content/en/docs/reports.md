---
title: Reports and formats
seoTitle: Cert Doctor reports - Markdown, HTML, JSON and redaction
description: "Write a Cert Doctor report as Markdown for a ticket, one self-contained HTML page or JSON, mask host names with --redact, and turn saved JSON into a page later."
lead: "One run, four ways to keep what it found, a short text for a ticket, and a mask for the parts that should not leave the building."
---

## Four formats

| Format | Switch | What it is |
|---|---|---|
| terminal | the default | the report as you read it, 100 columns wide, in colour when the output is a terminal |
| Markdown | `--format md` | the same report to attach to a ticket |
| HTML | `--format html` | one self-contained page, with no script in it and nothing fetched from anywhere |
| JSON | `--format json`, or `--json` | the report as data, checked against its schema before it is printed |

All four carry the same findings. A report written in one says nothing another would leave out.

## A short text for a ticket

A whole report is long, and most of it is about your machine. `--format ticket` writes an extract to paste into a ticket or an e-mail for whoever runs the server:

```
certdoctor https://api.example.com/ --redact --format ticket
```

It has the verdict, every layer that did not pass with the sentence that says why, the names of the layers that passed, and the certificates the server sent with their names, dates and fingerprints. It leaves out the trust stores, the proxy settings and the environment variables of your machine, and its last paragraph says so. When somebody asks for those, send the whole report.

The text is Markdown, and reads well where Markdown is not drawn. In the window, **Copy for a ticket** beside the verdict puts the same text on the clipboard.

> The sentences it keeps can name an internal host or a proxy. Add `--redact` when the ticket leaves your company, and read the text before you send it.

## Writing to a file

`--out` writes the report to the path you give instead of printing it:

```
certdoctor https://api.example.com/ --format html --out report.html
```

Apart from the certificate `--save-ca` saves when you ask for it ([Trust matrix](/docs/trust-matrix/)), this is the only file Cert Doctor ever writes. If it cannot be written - no space, no permission - the run ends with exit code `6` and says why.

## Masking internal names

A report holds internal host names and file system paths, and a path to somebody's home directory has their account name in it. That is what makes the report useful in a ticket. `--redact` replaces each host name, and the account name in each path, with a label such as `[host-1]` or `[name-1]`. The rest of a path stays, because it says which file a program reads:

```
certdoctor https://api.example.com/ --redact --format md --out report.md
```

Credentials are different. Proxy passwords, authorization headers and cookies are masked always, with or without `--redact`, because a mask that depends on a switch is one forgotten switch away from a leak.

> Read a report before you paste it somewhere public. Masking is a filter, not a guarantee.

## A page from a saved report

`--from` takes a report saved earlier with `--json` and writes it again in another format, without running anything:

```
certdoctor https://api.example.com/ --json --out report.json
certdoctor --from report.json --format html --out report.html
```

A single dash reads the JSON from standard input. `--from` ends with exit code `0` once the page is written, whatever the report found, and the run's own verdict stays in the report.

## The JSON schema

`certdoctor --version` prints the version of the tool and of the report schema it emits, so a JSON file from six months ago still says what produced it:

```
certdoctor --version
```
