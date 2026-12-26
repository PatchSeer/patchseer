# PatchSeer

PatchSeer keeps an eye on the security news for the software on your Windows PC. Every 6 hours it
lists what is installed (programs, Store apps, browser extensions, developer packages), reads public
security feeds and advisories, and tells you which ones are about something you actually have:

- **Urgent**: a program you have is under active attack (update it now), or something you have is flagged as malicious
  (remove it).
- **Fix soon**: an update with security fixes is waiting.
- **Windows pop-ups**: one when something urgent comes up, at most one a week when there is something
  you can fix, and one when a newer PatchSeer is out. Clicking any of them opens the report.
- A daily digest and a local report page with what to do, and the exact update command where one exists.

It is read-only towards your PC: it never installs, updates, uninstalls or changes anything. It uses
no AI, and it has no account, no server and no telemetry.

## What it can and cannot check

- **Checked on every PC:** Windows itself, extensions in Chrome, Edge, Brave and VS Code, npm, Python, Go and Rust
  packages, Claude Code and MCP servers.
- **Checked by name:** about 30 common programs, from a list that comes with PatchSeer (browsers, 7-Zip, WinRAR, VLC,
  Notepad++, Adobe Acrobat, TeamViewer and more: [the list](internal/translate/shared.json)).
- **Everything else is "not checked yet".** The report counts those programs and names them, and it does not say
  "All clear" while there are any. **Microsoft Office is one of them.** You can ask for a program to be added.
- **One Windows account.** Programs that another account on the same PC installed only for itself are not seen.

"Nothing to fix" means that no published advisory PatchSeer knows matches what it could check. It is not an antivirus.

Windows only, for now.

## What leaves your PC

Your list of software is never sent anywhere, with these exceptions only:

1. **Names and versions of open-source packages from public registries** (npm, PyPI, Go and the like)
   go to [OSV.dev](https://osv.dev) to look up known vulnerabilities. Your own projects' names are never sent.
2. **Chrome extension IDs, with Chrome's major version**, go to Google's extension update-check, to
   learn whether an extension was pulled. Chrome itself already sends the same IDs to the same address.
3. **The name of a news source that cannot be reached** goes to Cloudflare's DNS (1.1.1.1), only to
   tell a DNS failure apart from other failures.
4. **Phone pushes are off unless you turn them on.** If you do, a short generic text goes to the push
   address you chose: how many new urgent items there are, never which programs.

**One case PatchSeer cannot know:** a Python package you installed with a private index given only on the command line
(`pip install --index-url ...`). pip does not write that down, so the package's name and version are looked up like any
other. An index set in pip's, uv's or pipx's own files is recognised, and those packages are never asked about.

To list your programs, PatchSeer runs Windows' own `winget`, which downloads its package index from Microsoft, as it
does whenever it is used.

Once a day PatchSeer also asks GitHub which version of PatchSeer is the newest (after a failed try, again at the
next scan). That request says nothing about
your PC, not even which version you have. A PatchSeer you built yourself, without a version, does not ask.
You can turn this check off (below, "To turn off the check for a newer version").

Each news source is fetched directly by your own PC, for your own reading, like any feed reader.
PatchSeer redistributes nothing. Its requests say who they are (`PatchSeer/0.2` with a link here: the same
fixed text from every copy, whichever version it is), and it never tries to get past a site that blocks automated readers.

## Getting it running

1. Download `patchseer.exe` from the [latest release](../../releases/latest) and check its hash
   (below, "Checking a release").
2. Double-click it. A window asks **Install PatchSeer for this account? (y/n)**: type `y` and press
   Enter.

That is all. It copies itself to `%LOCALAPPDATA%\PatchSeer\bin\`, registers a scheduled task named
`PatchSeer` that scans every 6 hours with no window, for your account only (no admin rights), sets up
its pop-ups (one registry key for your account, holding the name they show), adds **PatchSeer report** to
the Start menu, runs the first scan and opens the report. The first scan has much to download and
takes up to 10 minutes, the next few about 3 minutes each, and later ones well under a minute. You can delete the
downloaded file afterwards. The same from a console is `patchseer install`.

Results land in `%USERPROFILE%\security-digest\`: `URGENT.md`, a dated digest each day, and
`report.html`. A file of yours that has one of these names is left alone. Running the installed `patchseer.exe` with no arguments lists every command.

**To update**, when the report says a newer PatchSeer is out: download `patchseer.exe` from the
[latest release](../../releases/latest), check its hash, and double-click it. It names the version you have and the
one in the file, and asks before it replaces anything. Your settings and what you acknowledged or set aside stay.
PatchSeer never downloads or installs an update by itself.

**To see a test pop-up**, in a console:

```powershell
& "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" popup-test
```

If nothing appears, look in the notification center (Windows key + N): "Do not disturb" keeps pop-ups
there. When Windows will not show PatchSeer's pop-ups at all, the report page says so.

**To turn pop-ups off**, one kind or more, edit `%LOCALAPPDATA%\PatchSeer\config\settings.json` (a kind you
leave out stays on):

```json
{
  "schema": "patchseer-settings@2",
  "scheduled_window": "hidden",
  "popups": { "urgent": true, "weekly": false, "new_version": true }
}
```

**To turn off the check for a newer version**, add `"update_check": false` to the same file:

```json
{
  "schema": "patchseer-settings@2",
  "scheduled_window": "hidden",
  "update_check": false
}
```

The report then says that the check is off. You will not hear of a newer PatchSeer, security fixes included, so look
at the releases page now and then.

Switching PatchSeer off in Windows' own Settings > System > Notifications works too, but then every report says
that pop-ups are off, in case that was not on purpose.

**To remove it**, in a console:

```powershell
& "$env:LOCALAPPDATA\PatchSeer\bin\patchseer.exe" uninstall
```

It removes the scheduled task, the pop-up registration, the Start menu entry and the program. A second question (default no)
offers to delete PatchSeer's saved state and its own files in the digest folder (`URGENT.md`,
`report.html` and the dated digests that it wrote); your other files there are never touched.

## "Windows protected your PC" and antivirus warnings

PatchSeer is not code-signed. The first time you run it, Windows SmartScreen may show **"Windows
protected your PC"**: choose **More info**, then **Run anyway**, but only after checking the hash
below. Some antivirus programs flag new, unsigned programs that read the list of installed software;
that is the same check, and the hash tells you whether the file is the published one.

## Checking a release

Every release is built by GitHub Actions from the tagged code, and the release lists the SHA-256 of
`patchseer.exe` (also in `patchseer.exe.sha256`). In PowerShell, in the folder you downloaded to:

```powershell
Get-FileHash .\patchseer.exe
```

The `Hash` must equal the published one. To check that the published file was built from this code,
rebuild it yourself with Go 1.27.5 (`go1.27.5`) from the release's tag, replacing `vX.Y.Z` with the tag:

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='windows'; $env:GOARCH='amd64'
go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.version=vX.Y.Z" -o patchseer.exe ./cmd/patchseer
Get-FileHash .\patchseer.exe
```

The same code, Go version and flags give the same file, so the hashes must match.

## About the code

Comments in the code often cite the project's design notes by section or question number (for
example "spec §3.3" or "Question 27"). Those notes are not published; the comments themselves say
what each rule is for.

## Requests and reports

- **A program shows as "not checked yet"?** Open an issue with the program request template.
  Issues are public.
- **A security problem in PatchSeer itself?** See [SECURITY.md](SECURITY.md).

## Licence

GPL-3.0-or-later. Copyright the PatchSeer authors. You may use, change and pass on PatchSeer; a
changed version you pass on must come with its source code under the same licence. See
[LICENSE](LICENSE).
