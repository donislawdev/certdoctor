---
title: The window
seoTitle: certdoctor-gui - the certificate diagnosis in a window
description: "certdoctor-gui shows the same report in a window on Windows, Linux and macOS: type the address, press Diagnose, read the report and save it."
lead: "The same diagnosis without a terminal, for anyone who would rather type an address into a box."
---

## What it does

Type the address that fails, press **Diagnose**, and read the report: the sentence naming the cause on top, the layers on the left, the evidence of each one beside them. Save the report as HTML, Markdown or JSON, or press **Copy for a ticket** beside the verdict: it puts a [short text](/docs/reports/) on the clipboard, ready to paste into a ticket or an e-mail.

The window runs the command line that sits next to it and shows what it reports, so it knows nothing the command line does not, and the two never disagree. The options it offers are the command line's switches.

## After a fix

Run the command from the report, then press **Run again**. Under the new verdict the window says what is different from the run before: whether the result changed, how many trust stores now trust the server and how many no longer do. **What changed**, above the layers, lists every difference, with the answer then and the answer now. When nothing is different, the window says that too.

- It compares two runs of the same address with the same options. The first run of an address has nothing to compare with.
- The earlier report stays in memory until you close the window. It is not written to disk.
- On Windows the window reads your account's environment variables again before every diagnosis, so a `setx` fix shows as soon as you press **Run again**. A terminal that was already open keeps the old value. If you started the window from a terminal that has its own value of that variable, the window keeps using that value.
- An `export` command on Linux and macOS reaches only the terminal you typed it in. Run `certdoctor` there to check that fix.

## Settings

The **Settings** tab, beside Diagnose and Tools, holds what the window starts with. A change applies at once, so there is nothing to save.

- **Language** - English or Polish, or the one your system uses. The report and the answers of the tools stay in English, because they are the text the command line prints.
- **Text size** - from 100% to 150%. Everything in the window grows with the text.
- **Window size** - whether the window opens at the size you left it.
- **New diagnosis** - the PAC script, the time limits and the masking that every diagnosis starts with. You can still change them for one run.
- **Folder** - the one suggested when you save a report.
- **Addresses** - whether the window suggests the last ten addresses you diagnosed. Off until you turn it on.

These settings belong to the window. The `certdoctor` command does not read them, so a script gives the same result on every machine.

## Where it runs

{{< downloads "certdoctor-gui" >}}

Each archive carries the command line as well. The [download page](/download/) has them all.

## Keep its files together

The window starts the `certdoctor` that sits next to it, so keep the files of the archive in one folder.

On Windows, the `opengl` folder holds a software renderer. On a machine whose graphics driver offers no OpenGL 2.1 - a virtual machine without 3D acceleration, or a Remote Desktop session - the window starts again with it, by itself.

On macOS, keep the bundle and the links next to it together. The signature and Apple's notarisation belong to the bundle, so a program copied out of it on its own is not the program Apple checked.

On Linux, the window needs a desktop session with OpenGL. It loads `libGL.so.1` and `libwayland-client.so.0`, which a desktop installation has. It also needs the GNU C library, glibc, 2.38 or newer - `ldd --version` prints the one you have.

## What it keeps

Its settings, in one file called `settings.json` in your user folder - `AppData\Roaming\fyne\dev.donislaw.certdoctor` on Windows, `~/.config/fyne/dev.donislaw.certdoctor` on Linux and `~/Library/Preferences/fyne/dev.donislaw.certdoctor` on macOS. The file holds what you chose on the Settings tab, the folder you last saved a report to and the size the window was closed at. It holds no report.

The addresses you diagnose are kept only when you turn that on: the last ten, each without its path and without a password. **Forget**, on the Settings tab, erases the addresses, the last folder and the size.

Fyne, the toolkit the window is built with, creates that folder when the window starts, and an empty one of the same name in your user cache folder. Delete both when you remove the window.

**Choose**, in the dialog that saves a file, opens your system's own folder window: File Explorer's on Windows, the open panel on macOS, your desktop's on Linux. The system may remember things about it. Windows, for one, notes the last folder and the size of that window for every program, in the registry. Cert Doctor neither reads nor writes that note.
