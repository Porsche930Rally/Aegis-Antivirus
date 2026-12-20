# Aegis 10

**Michael Martinez · YS3F-1MJM**

A Windows 10 desktop prototype with independent local ClamAV scanning, an
optional folder guard, and screened file release.

## Run on Windows 10 x64

1. Extract the entire ZIP to a regular, user-writable folder and open
   **Aegis10.exe**. Keep the runtime and ClamAV folders beside it.
2. Click **Scan now**. Aegis downloads ClamAV definitions automatically if
   needed, then starts scanning. The first download requires internet access.
   Once definitions are present, scans can run offline.

## Open from CMD 2.0

At Alfred's prompt, register Aegis using the actual location you extracted it to.

```text
addapp antivirus = "C:\Tools\Aegis10\Aegis10.exe"
antivirus
```

Type `antivirus` or `open antivirus` on future runs. This uses CMD 2.0's
built-in app alias feature and opens the Aegis desktop menu.

## Use the scanner and guard

- **Scan now** checks Downloads, Desktop, and the user and common Windows
  Startup folders and reports detections. Use **Scan folder** for other locations.
- **Scan file** or **Scan folder** runs an on-demand scan. You can select a
  drive or user folder. Aegis automatically skips its own folders. Choose whether
  detected files should be quarantined or reported only. ClamAV limits individual files to just under 2 GiB and limits total
  decompressed data per scan target. Inaccessible files and reparse points
  are skipped. Scan limits are reported as incomplete.
- **Watch folder** checks the selected folder and its subfolders. It scans the
  initial contents, then scans new and changed files. It downloads signatures
  automatically when needed and shows its status in the Folder Guard panel. It polls between jobs
  while Aegis is open. It retries unreadable files and failed quarantine
  actions after a short delay. Scan or update jobs delay the next guard pass.
- **Screen file copy** saves a new copy only after ClamAV returns an OK verdict
  for the staged bytes. Choose a new filename on a filesystem that supports
  Windows alternate data streams, such as NTFS. The output gets the Windows
  Internet zone mark. The original file stays accessible throughout.
- **Quarantine** lists isolated files and restores the selected one to its
  original path. Restore fails if that path already exists. The guard can
  detect and quarantine a restored file again if its folder is still watched.
- **Detect unwanted apps** adds ClamAV PUA signatures. PUA hits are reported
  for review and blocked from screened release.
- **Cancel** stops the current scan or signature update. Closing the window
  also requests cancellation and ends Folder Guard.
- **Save report** exports the current session's logs. Reports may contain
  private file paths.

## Protection boundaries

The folder guard reacts after a write and cannot prevent another process from
opening or executing the original first. The screened-copy workflow gates only
the copies it creates. System-wide blocking would require a signed Windows file
system minifilter or comparable Windows enforcement mechanism. Keep your
existing real-time antivirus enabled.

Quarantine is a per-user move to a local vault. It works on the same volume
and may fail for open or restricted files. Other copies and hard links remain
accessible. The vault is under `%LOCALAPPDATA%\Aegis10` and is not a sandbox.
Encrypted files and scan-limit alerts are flagged for review and are blocked
from screened release. Scan verdicts cover the submitted file's primary stream,
and ClamAV's format support and archive limits still apply.

## Bundled components

Includes ClamAV 1.5.5 and Astral's CPython 3.13.18 Windows distribution.
ClamAV source and licenses are included. Python and Tcl/Tk notices are
in the runtime directory. Definitions are retrieved by FreshClam.

## Email, web, and Windows protection

- **Scan saved email** scans exported EML and MBOX files with ClamAV's mail,
  attachment and phishing inspection. It reads local files and reports
  detections. The Scan folder and Folder Guard features can also scan saved
  mail and downloads. Live mailboxes and chat applications are outside its scope.
- **Browser Guard setup** shows how to enable the bundled Chrome or Edge
  extension. Load the `browser-guard` directory as an unpacked extension,
  open its toolbar popup, and enable phishing blocking. It updates from the
  OpenPhish Community Feed every 12 hours while the browser runs and applies
  the list locally. It blocks matching URLs exactly, and sends no browsing
  history to the feed. See https://www.openphish.com/phishing_feeds.html.
  Disable or remove the extension from the browser's Extensions page.
  In the Browser Guard popup, turn on **Pause new downloads for review**.
  Use **Ctrl+J** to resume or cancel a held download. The extension requests a
  pause as soon as the browser reports a new download. A fast download may
  finish first. Download hold is a manual review step. To check the completed
  file for malware, use **Scan file** in Aegis.
  If Browser Guard is already loaded, select the new extracted browser-guard
  folder in Extensions, or click Reload if you replaced the existing files.
- **Windows protection** optionally reports Defender status and opens Windows
  Security for managing Windows' real-time protection.
- **Export rescue scanner** copies the bundled Linux x64 ClamAV scanner and
  your current definitions. Boot an Ubuntu Desktop live USB in Try Ubuntu
  mode and follow the export's RESCUE-README.txt. Aegis scans the selected
  partition read-only without internet access or Defender. The export
  requires a separate bootable live environment.


## Background mode

Enable **Run in background at sign-in** to launch Aegis minimized when you
sign into this Windows account. Choose **Watch folder** once and Aegis resumes
monitoring it on subsequent sign-ins. Closing the dashboard minimizes Aegis
to the taskbar while this option is enabled. Use **Exit Aegis** to end the
current session or turn the option off to remove its sign-in entry. Turn it
off before moving the portable folder, then enable it from the new location.

The background monitor operates with your Windows user permissions.


## Automated Mode

Click **Enable Automated Mode** to enable sign-in launch, check for
signature updates every six hours, and run a report-only Quick Scan at
launch and every 24 hours. Aegis keeps your selected Folder Guard folder
or starts watching Downloads if that folder exists. Folder Guard continues
its existing quarantine behavior. Browser Guard has its own browser setting.

**Disable Automated Mode** stops its scan and update schedule. The separate
auto-update, Folder Guard, and sign-in controls manage those features.
Automated Mode runs with your account's normal permissions at sign-in.


## Notification area

Select **Hide minimized window in notification area** to remove the
taskbar button when minimized. Click the Aegis icon by the Windows clock
(or inside the hidden-icons menu) to reopen the dashboard. Use **Exit Aegis**
in the dashboard to stop monitoring.

## Process rules

Use **Process rules** to select an executable path from the list of running
processes, or choose an EXE file. **Allow** records an exception to your
process rules. It never exempts a file from malware scanning. **Stop**
requests termination of matching running programs at that exact path
while Aegis is open. Guard checks run every five seconds, independent of
file scans. Windows system files and the Aegis install folder are excluded.
Windows can refuse termination of some processes, depending on permissions.
Rules apply after launch and do not act as a Windows execution allowlist.

## Settings password

Choose **Settings password** to set or change the PIN or password for
dashboard settings. The minimum is four characters. To remove it, verify the current password and submit a blank new
password. The app stores a salted password verifier. The password gates
edits through the dashboard, including process rules. Windows permissions
govern direct access to Aegis files and settings outside the dashboard.

## All-Out Scan and site containment

**All-Out Scan** checks accessible files on the Windows drive with detection
for potentially unwanted apps enabled. It reports matches for review.
The engine's file size, junction and access limits still apply.

In the Browser Guard popup, **Block site and close this tab** blocks navigation
to the current hostname and its subdomains for this browser session, then
closes the selected tab. Remove the block from Browser Guard when needed.
This does not close other open tabs or undo changes already made on disk.

Select **Windows protection → Check network settings** to see Windows Firewall
profiles, current network categories and the local Remote Desktop host setting.
This is a read-only configuration check. It does not inspect Wi-Fi traffic.
Automated Mode also checks these settings every ten minutes while Aegis is
running and logs changes in Activity. Windows Firewall enforces network
policy independently.

## First-run setup

The first interactive launch opens **Welcome to Aegis**. You can set up
Automated Mode and optionally enable Windows Firewall for the Public
network profile. The firewall option requests Windows administrator
approval and preserves the existing rules. Use **Setup** to reopen it.

In **Process rules**, **Stop once** ends the selected running instances
without saving a rule. **Always stop selected** applies to future matching
processes while Aegis is running.

## RAM protection

Open **RAM settings** to enable alerts for sudden growth in a process's
working set when the PC has low available physical RAM. The slider sets a
0–100 GiB process threshold. Zero uses 75% of installed RAM. The monitor
samples about every five seconds. Growth must be at least 512 MiB between
samples. Low available RAM means at most 10% of total RAM or 512 MiB,
whichever is greater.

Automatic stopping is separate and off by default. Aegis alerts first,
then rechecks identity, usage and available RAM on the next poll before
it stops a process. Windows, Aegis and allow-listed apps are excluded from
automatic stopping. Windows notification settings can suppress balloons.
Activity keeps the alert while Aegis is running.

**Scan RAM** runs ClamAV's loaded-module scan in report-only mode. Run Aegis
as administrator for this scan. Aegis also reports private writable and
executable page metadata where accessible. These findings can come from
legitimate software and do not trigger termination.

## Dashboard themes

Choose **Graphite + Mint**, **Obsidian + Ice Blue**, or **Light Titanium**
from **Theme** in the sidebar. Aegis remembers your choice. Scans,
Quarantine, and Settings are accessible from the same sidebar.

## Updating an installed copy

Choose **Exit Aegis** in the dashboard before running setup. Closing the
window can leave Aegis running in the notification area. If setup reports
a locked file, exit Aegis and use **Retry**.
