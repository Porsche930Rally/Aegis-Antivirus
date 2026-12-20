# Aegis-Antivirus
The Quest for inpenetrable antivirus protection

Windows 10 x64 security toolkit by **Michael Martinez · YS3F-1MJM**.

Aegis uses ClamAV for local file and loaded-module scans. It includes Folder
Guard, process rules, RAM pressure alerts, browser controls, and a rescue
scanner export. See [the application README](installer/Aegis10/README.md)
for Windows setup and feature details.

The project source is in `installer/Aegis10`. The packaged Windows installer
belongs in a GitHub release asset. The v0.19 setup is unsigned. Its SHA-256 is
`55238cafcc8de1001cc116624069f0fd3f1eef14d121b3041bedc00e92315c1c`.

The release ZIP SHA-256 is `5868ac314246db05c91f82cda71aca913bbee16e203dfa433445c8ef316a750f`.

## Rebuild the v0.19 installer

The NSIS recipe expects the full `installer/Aegis10` payload. For changes to
the Python and browser sources, stage the bundled runtime, launcher, ClamAV
binaries, rescue binaries, and accompanying license/source files from the
v0.19 installer using 7-Zip. Overlay the files in `installer/Aegis10` on that
payload and place `Aegis.nsi` beside the resulting `Aegis10` directory.
Run `makensis Aegis.nsi` from that directory. It writes the setup executable
to the parent directory. Preserve the distribution's third-party license
notices and ClamAV source archive when redistributing its binaries.

The launcher source is included for maintenance. This rebuild procedure
uses the existing launcher executable unchanged.
