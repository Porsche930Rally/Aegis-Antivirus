"""Windows RAM pressure monitoring using OS-reported counters."""
import ctypes as c
from ctypes import wintypes as w

from process_rules import Processes

GIB = 1024 ** 3
GROWTH = GIB // 2


class SystemMemory(c.Structure):
    _fields_ = [("length", w.DWORD), ("load", w.DWORD)] + [
        (name, c.c_uint64) for name in ("total", "available", "page_total",
                                        "page_available", "virtual_total",
                                        "virtual_available", "extended_available")
    ]


class ProcessMemory(c.Structure):
    _fields_ = [("size", w.DWORD), ("faults", w.DWORD)] + [
        (name, c.c_size_t) for name in ("peak_working", "working", "peak_paged",
                                        "paged", "peak_nonpaged", "nonpaged",
                                        "pagefile", "peak_pagefile")
    ]


class MemoryRegion(c.Structure):
    _fields_ = [
        ("base", c.c_void_p), ("allocation_base", c.c_void_p),
        ("allocation_protection", w.DWORD), ("partition", w.WORD),
        ("size", c.c_size_t), ("state", w.DWORD), ("protection", w.DWORD),
        ("type", w.DWORD),
    ]


def is_pressure(total, available):
    return total > 0 and available <= max(GIB // 2, total // 10)


def crossed_limit(total, available, chosen_gib, before, now):
    limit = chosen_gib * GIB if chosen_gib else total * 3 // 4
    return is_pressure(total, available) and now >= limit and now - before >= GROWTH


class MemoryMonitor:
    def __init__(self):
        self.processes = Processes()
        system = c.WinDLL("kernel32", use_last_error=True)
        self.global_status = system.GlobalMemoryStatusEx
        self.global_status.argtypes = [c.POINTER(SystemMemory)]
        self.global_status.restype = w.BOOL
        self.process_status = system.K32GetProcessMemoryInfo
        self.process_status.argtypes = [w.HANDLE, c.POINTER(ProcessMemory), w.DWORD]
        self.process_status.restype = w.BOOL
        self.process_times = system.GetProcessTimes
        self.process_times.argtypes = [w.HANDLE] + [c.POINTER(w.FILETIME)] * 4
        self.process_times.restype = w.BOOL
        self.query_region = system.VirtualQueryEx
        self.query_region.argtypes = [w.HANDLE, c.c_void_p, c.POINTER(MemoryRegion), c.c_size_t]
        self.query_region.restype = c.c_size_t
        self.previous = None
        self.warned = set()
        self.pending = {}

    def physical(self):
        data = SystemMemory(c.sizeof(SystemMemory))
        if not self.global_status(c.byref(data)):
            raise c.WinError(c.get_last_error())
        return data.total, data.available

    def sample(self, handle):
        data = ProcessMemory(c.sizeof(ProcessMemory))
        times = [w.FILETIME() for _ in range(4)]
        if (not self.process_status(handle, c.byref(data), c.sizeof(data))
                or not self.process_times(handle, *(c.byref(value) for value in times))):
            return None
        created = (times[0].dwHighDateTime << 32) + times[0].dwLowDateTime
        return created, data.working

    def poll(self, limit, auto_stop, allowed, stop, alert):
        total, available = self.physical()
        current = {}
        hot = set()
        pending = {}
        for pid, path in self.processes.list():
            if stop():
                return
            handle = self.processes.open(0x1000, False, pid)
            if not handle:
                continue
            try:
                sample = self.sample(handle) if self.processes.image(handle) == path else None
            finally:
                self.processes.close(handle)
            if not sample:
                continue
            created, used = sample
            identity = (pid, created)
            current[identity] = used
            if self.previous is None or not is_pressure(total, available):
                continue
            before = self.previous.get(identity, 0)
            if identity in self.pending:
                if auto_stop and path not in allowed:
                    self.stop_under_pressure(pid, path, created, self.pending[identity],
                                             limit, stop, alert)
                continue
            if crossed_limit(total, available, limit, before, used):
                hot.add(identity)
                if identity in self.warned:
                    continue
                alert(f"{path} (PID {pid}) reached {used/GIB:.1f} GiB. "
                      f"Available system RAM: {available/GIB:.1f} GiB.")
                if auto_stop and path not in allowed and self.processes.may_stop(path):
                    pending[identity] = before
        self.pending = pending
        self.previous = current
        self.warned = (self.warned & current.keys() if is_pressure(total, available) else set()) | hot

    def stop_under_pressure(self, pid, path, created, before, limit, stop, alert):
        if not self.processes.may_stop(path) or stop():
            return
        handle = self.processes.open(0x1001, False, pid)
        if not handle:
            alert(f"Windows did not allow Aegis to stop PID {pid}.")
            return
        try:
            sample = self.sample(handle) if self.processes.image(handle) == path else None
            total, available = self.physical()
            if (sample and sample[0] == created and not stop() and
                    crossed_limit(total, available, limit, before, sample[1])):
                ended = self.processes.terminate(handle, 1)
                alert(f"{'Stopped' if ended else 'Could not stop'} PID {pid}: {path}")
        finally:
            self.processes.close(handle)

    def executable_regions(self, stop):
        for pid, path in self.processes.list():
            if stop():
                return
            handle = self.processes.open(0x0400, False, pid)
            if not handle:
                continue
            try:
                region = MemoryRegion()
                address = 0
                total = 0
                for _ in range(8192):
                    if stop() or not self.query_region(handle, address, c.byref(region), c.sizeof(region)):
                        break
                    if region.state == 0x1000 and region.type == 0x20000 and region.protection & 0xFF == 0x40:
                        total += region.size
                    end = (region.base or 0) + region.size
                    if end <= address:
                        break
                    address = end
                if total >= 65536:
                    yield pid, path, total
            finally:
                self.processes.close(handle)
