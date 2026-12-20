AEGIS RESCUE

Aegis runs its own copy of ClamAV from a Linux live session. It produces
a report and leaves scanned files in place.

1. In Windows, run Aegis, select Update signatures, then Export rescue scanner.
   Save the export to a writable data USB or another location readable from Linux.
2. Boot an Ubuntu Desktop x64 live USB using Try Ubuntu. The Aegis export is
   the scanner bundle. Use a separate boot USB if preparing a USB would erase
   the drive containing your export.
3. Open a terminal in the exported Aegis-Rescue directory. List devices:

       bash Aegis-Rescue.sh --list

4. Pick the Windows NTFS partition by size and label. Substitute its real
   device path below. The script mounts it read-only with ntfs-3g.

       bash Aegis-Rescue.sh --partition /dev/nvme0n1p3

   For a directory already accessible from the live session, use:

       bash Aegis-Rescue.sh --folder /path/to/folder

   To keep console output, append:  2>&1 | tee ~/aegis-rescue.log
   Copy the report to a writable USB before leaving the live session.

A locked BitLocker volume must be unlocked separately before it can be
scanned. The script stops if it cannot mount the selected partition
read-only. Scan limits, inaccessible files and encrypted archives can
produce incomplete coverage. The exported definitions work without network
access. To refresh them, update Windows Aegis and export again.

ClamAV 1.5.5 binaries originate from Cisco Talos. ClamAV license notices and
corresponding source are included with the Windows Aegis release.
