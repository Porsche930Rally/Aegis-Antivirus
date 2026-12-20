"""Manage exact-path process rules through Windows process handles."""
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path


def key(path):
    return os.path.normcase(os.path.normpath(str(path)))


def load_rules(file):
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError("Invalid process rules file.")
    return {path: action for path, action in data.items()
            if action in ("allow", "stop")}


def save_rules(file, rules):
    staged = file.with_suffix(".tmp")
    staged.write_text(json.dumps(rules, indent=2), encoding="utf-8")
    staged.replace(file)


class Processes:
    def __init__(self):
        system = c.WinDLL("kernel32", use_last_error=True)

        def bind(name, result, *args):
            fn = getattr(system, name)
            fn.restype = result
            fn.argtypes = args
            return fn

        self.enumerate = bind("K32EnumProcesses", w.BOOL, c.POINTER(w.DWORD),
                              w.DWORD, c.POINTER(w.DWORD))
        self.open = bind("OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        self.get_path = bind("QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD,
                             w.LPWSTR, c.POINTER(w.DWORD))
        self.terminate = bind("TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
        self.close = bind("CloseHandle", w.BOOL, w.HANDLE)
        get_windows = bind("GetWindowsDirectoryW", w.UINT, w.LPWSTR, w.UINT)
        buffer = c.create_unicode_buffer(32768)
        if not 0 < get_windows(buffer, len(buffer)) < len(buffer):
            raise OSError("Windows directory unavailable.")
        self.protected = (Path(key(buffer.value)), Path(key(Path(__file__).resolve().parent)))

    def may_stop(self, path):
        candidate = Path(key(path))
        return candidate.is_absolute() and not any(candidate.is_relative_to(folder)
                                                    for folder in self.protected)

    def image(self, handle):
        buffer = c.create_unicode_buffer(32768)
        size = w.DWORD(len(buffer))
        if self.get_path(handle, 0, buffer, c.byref(size)):
            return key(buffer.value)
        return None

    def list(self):
        count = 1024
        while True:
            ids = (w.DWORD * count)()
            used = w.DWORD()
            if not self.enumerate(ids, c.sizeof(ids), c.byref(used)):
                raise c.WinError(c.get_last_error())
            if used.value < c.sizeof(ids):
                break
            count *= 2
        for pid in ids[:used.value // c.sizeof(w.DWORD)]:
            if not pid or pid == os.getpid():
                continue
            handle = self.open(0x1000, False, pid)
            if handle:
                try:
                    path = self.image(handle)
                    if path:
                        yield pid, path
                finally:
                    self.close(handle)

    def stop_one(self, pid, path, should_stop=lambda: False):
        if pid <= 0 or pid == os.getpid() or not self.may_stop(path) or should_stop():
            return None
        handle = self.open(0x1001, False, pid)
        if not handle:
            return f"Could not stop PID {pid}: {path}"
        try:
            if self.image(handle) != path or should_stop():
                return None
            if self.terminate(handle, 1):
                return f"Stopped PID {pid}: {path}"
            return f"Could not stop PID {pid}: {path}"
        finally:
            self.close(handle)

    def stop_matches(self, blocked, should_stop):
        for pid, path in self.list():
            if should_stop():
                return
            if path in blocked:
                message = self.stop_one(pid, path, should_stop)
                if message:
                    yield message
