"""Read Windows Defender status and open the operating system's security UI."""
import ctypes
import json
import os
from pathlib import Path

from engine import run

STATUS_COMMAND = (
    "$ErrorActionPreference='Stop'; "
    "Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, "
    "RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected "
    "| ConvertTo-Json -Compress"
)


NETWORK_COMMAND = (
    "$ErrorActionPreference='SilentlyContinue'; "
    "$fw=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object "
    "{@{Name=[string]$_.Name;Enabled=[string]$_.Enabled}}); "
    "$net=@(Get-NetConnectionProfile | ForEach-Object "
    "{@{Interface=[string]$_.InterfaceAlias;Category=[string]$_.NetworkCategory}}); "
    "$rdp=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
    "-Name fDenyTSConnections).fDenyTSConnections; "
    "@{Firewall=$fw;Networks=$net;RdpDenied=$rdp} | ConvertTo-Json -Compress -Depth 4"
)


def powershell_path():
    if os.name != "nt":
        raise OSError("Windows Security status requires Windows.")
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError("Could not locate Windows PowerShell.")
    return Path(buffer.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def query_windows(command, stop):
    result = run(powershell_path(), ["-NoProfile", "-NonInteractive", "-Command", command], 25, stop)
    if result.returncode:
        raise RuntimeError(result.stdout.strip() or "Windows did not return security status.")
    status = json.loads(result.stdout)
    if not isinstance(status, dict) or not status:
        raise RuntimeError("Windows did not return security status.")
    return status


def get_status(stop):
    return query_windows(STATUS_COMMAND, stop)


def get_network_status(stop):
    data = query_windows(NETWORK_COMMAND, stop)
    firewall = [f"{entry['Name']}: {entry['Enabled']}" for entry in data.get("Firewall", [])]
    networks = [f"{entry['Interface']}: {entry['Category']}" for entry in data.get("Networks", [])]
    denied = data.get("RdpDenied")
    rdp = "Allowed" if denied == 0 else "Denied" if denied == 1 else "Unavailable"
    return "\n".join((
        "Firewall profiles · " + (", ".join(firewall) or "Unavailable"),
        "Network profiles · " + (", ".join(networks) or "Unavailable"),
        f"Remote Desktop host setting · {rdp}",
    ))


def enable_public_firewall(stop):
    command = (
        "$ErrorActionPreference='Stop'; "
        "$netsh=Join-Path (Split-Path (Split-Path $PSHOME -Parent) -Parent) 'netsh.exe'; "
        "$p=Start-Process -FilePath $netsh -ArgumentList "
        "'advfirewall set publicprofile state on' -Verb RunAs -Wait -PassThru; "
        "if ($p.ExitCode -ne 0) { exit $p.ExitCode }"
    )
    result = run(powershell_path(),
                 ["-NoProfile", "-NonInteractive", "-Command", command], 120, stop)
    if result.returncode:
        raise RuntimeError(result.stdout.strip() or "Windows did not enable Public Firewall.")
    status = query_windows(NETWORK_COMMAND, stop)
    if not any(item.get("Name") == "Public" and item.get("Enabled") == "True"
               for item in status.get("Firewall", [])):
        raise RuntimeError("Could not verify that Windows enabled the Public Firewall profile.")
    return "Windows Firewall is enabled for Public networks."


def open_security():
    if os.name != "nt":
        raise OSError("Windows Security requires Windows.")
    os.startfile("windowsdefender://Threat")
