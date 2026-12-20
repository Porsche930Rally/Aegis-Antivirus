"""Opt-in launch for the current Windows user."""
import os
from pathlib import Path

KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NAME = "Aegis10"


def command():
    script = Path(__file__).resolve().with_name("aegis.py")
    runtime = script.parent / "runtime" / "pythonw.exe"
    return f'"{runtime}" -E -s "{script}" --background'


def enabled():
    if os.name != "nt":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            value, _ = winreg.QueryValueEx(key, NAME)
            return value == command()
    except FileNotFoundError:
        return False


def set_enabled(on):
    import winreg

    if on:
        value = command()
        if len(value) > 260:
            raise OSError("Move Aegis to a shorter folder path to enable sign-in launch.")
        runtime = Path(__file__).resolve().parent / "runtime" / "pythonw.exe"
        if not runtime.is_file():
            raise OSError("Extract the entire portable ZIP before enabling sign-in launch.")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, NAME, 0, winreg.REG_SZ, value)
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, NAME)
        except FileNotFoundError:
            pass
