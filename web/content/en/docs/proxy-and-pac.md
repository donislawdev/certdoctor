---
title: Proxy and PAC script
seoTitle: Which proxy does this URL use? Proxy and PAC diagnosis
description: "Which proxy a URL really goes through, and which programs go past it: environment variables, Windows settings, the PAC script, git, npm, pip, Java and 407."
lead: "On one machine the proxy is decided in several places at once, and different programs listen to different ones."
---

## Where the proxy is decided

The proxy layer, `L2`, reads every place that can name a proxy and shows them side by side:

- **the environment variables** - `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, each in both spellings, which command-line tools and most runtimes follow,
- **the Windows Internet Settings** - what Edge, Chrome and .NET programs follow, including the address of a PAC script,
- **the WinHTTP settings** - what Windows services follow, which are set apart from the ones above and often differ from them.

When these disagree, the report says which program follows which, so a browser that connects and a service that does not stop being a mystery.

## Which programs use the proxy

A proxy in the Windows settings does not mean that every program uses it. The browser does, `git` and `npm` do not read those settings at all, and Python programs stop reading them once any variable whose name ends in `_PROXY` is set. So the page opens and `git clone` fails.

For each of these programs on your PATH the report says whether it goes through the proxy to this URL or straight to the server, and what decides that: git, curl, Node.js, npm, Yarn, pnpm, Python, pip, the Azure CLI, gcloud, Conda, the AWS CLI and Java, and on Windows also PowerShell 7 and Windows PowerShell. The answer comes from the program's own settings, the variables and the settings of your account. No program is started to find it out.

A program that goes past a proxy this machine names gets the command that sends it through:

```
git config --global http.https://api.example.com.proxy http://proxy.example.com:8080
```

Where a command would not work or would show a secret, a sentence says why there is none: the proxy asks for a password, it did not answer, or its address holds a user name and a password. A program that somebody told to leave this address out of the proxy, with `NO_PROXY` or with its own setting, is not going past it and gets no command.

When a program goes past the proxy, `L2` says `WARN` and names it. A warning alone does not change the [exit code](/docs/exit-codes/).

## The PAC script

A proxy auto-configuration script is a small JavaScript program that decides, URL by URL, which proxy to use. Many companies send one host past the proxy everything else goes through, and the only way to know what a script does for your URL is to run it.

Cert Doctor fetches the script your machine names and runs it in a sandbox to see where it sends this URL. The answer is reported for the script itself, not for the setting that named it, so two settings naming two scripts that disagree are both shown.

The script runs in a process of its own, apart from the diagnosis. A script that never finishes or asks for more memory than a proxy decision needs is stopped without stopping the diagnosis: its row says `UNKNOWN` and the rest of the report is complete.

A script that answers nothing usable is reported as `UNKNOWN`, never as a direct connection: guessing "no proxy" would send you looking in the wrong place.

## A PAC script your machine does not name

`--pac-url` asks about a script by its address, whether or not anything on the machine names it. On Linux, where there is no system-wide PAC setting, this is the way to ask:

```
certdoctor https://api.example.com/ --pac-url http://wpad.example.com/proxy.pac
```

## Does the proxy want credentials

When a proxy applies, Cert Doctor asks it whether it accepts the connection without credentials. A proxy that answers `407 Proxy Authentication Required` is named, with the authentication schemes it offers. [407 Proxy Authentication Required](/errors/407-proxy-authentication-required/) says what to do about it.

## Passwords in proxy addresses

A proxy address can carry a user name and a password, as in `http://user:secret@proxy:8080`. The password is cut off where the address is read, so it never reaches a report or a log, with or without `--redact`.
