"""ClamAV integration and per-user quarantine."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

BATCH_BYTES = 128 * 1024 * 1024
CLAMAV_MAX_FILE_BYTES = (1 << 31) - 3
REPARSE_POINT = 0x400


def stamp(path):
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & REPARSE_POINT:
        raise OSError("Reparse point or symbolic link")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def files_under(root, report, excluded=(), stop=lambda: False):
    try:
        if stop() or any(root.is_relative_to(path) for path in excluded):
            return
        stamp(root)
        if root.is_file():
            yield root
            return
        if not root.is_dir():
            raise OSError("Path is unavailable")
        for directory, folders, names in os.walk(root, onerror=lambda exc: report(str(exc))):
            if stop():
                return
            for name in folders[:]:
                child = Path(directory, name)
                if child in excluded:
                    folders.remove(name)
                    continue
                try:
                    stamp(child)
                except OSError as exc:
                    folders.remove(name)
                    report(f"Skipped {Path(directory, name)}: {exc}")
            for name in names:
                if stop():
                    return
                yield Path(directory, name)
    except OSError as exc:
        report(f"Skipped {root}: {exc}")


class Cancelled(Exception):
    """The user stopped the operation."""


def run(executable, arguments, timeout, stop=lambda: False, *, env=None):
    if stop():
        raise Cancelled
    command = [str(executable), *map(str, arguments)]
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        command, cwd=executable.parent, stdout=subprocess.PIPE, env=env,
        stderr=subprocess.STDOUT, text=True, errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process:
        try:
            while not stop():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    output, _ = process.communicate(timeout=min(0.2, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if stop():
                    raise Cancelled
                return subprocess.CompletedProcess(command, process.returncode, output)
            raise Cancelled
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


def certificate_args(executable):
    certs = executable.parent / "certs"
    return [f"--cvdcertsdir={certs}"] if certs.is_dir() else []


class Engine:
    def __init__(self, bin_dir, data):
        self.scanner = bin_dir / "clamscan.exe"
        self.updater = bin_dir / "freshclam.exe"
        self.data = data
        self.database = data / "signatures"
        self.vault = data / "quarantine"
        for path in (self.database, self.vault):
            path.mkdir(parents=True, exist_ok=True)

    def has_signatures(self):
        return any(self.database.glob("*.c[vl]d"))

    def update(self, stop=lambda: False):
        config = self.data / "freshclam.conf"
        config.write_text("DatabaseMirror database.clamav.net\n", encoding="ascii")
        result = run(self.updater, [
            f"--config-file={config}", f"--datadir={self.database}",
            *certificate_args(self.updater)
        ], 900, stop)
        summary = "\n".join(line for line in result.stdout.splitlines()
                            if line.strip() and not line.lstrip().startswith("Time:"))
        if result.returncode:
            raise RuntimeError(summary or f"FreshClam exit {result.returncode}")
        return summary or "Signature update complete."

    def scan(self, paths, report, action=None, stop=lambda: False, progress=None,
             *, detect_pua=False):
        if not self.has_signatures():
            raise RuntimeError("Select Update signatures before scanning.")
        count = flagged = incomplete = 0
        candidates = iter(paths)
        exhausted = False
        while not exhausted and not stop():
            with tempfile.TemporaryDirectory(dir=self.data) as temporary:
                batch = {}
                total = 0
                while len(batch) < 1024 and total < BATCH_BYTES and not stop():
                    path = next(candidates, None)
                    if path is None:
                        exhausted = True
                        break
                    sample = None
                    try:
                        original = stamp(path)
                        if not path.is_file():
                            raise OSError("Requires a regular file")
                        if original[2] > CLAMAV_MAX_FILE_BYTES:
                            raise OSError("File exceeds the ClamAV per-file limit of just under 2 GiB")
                        sample = Path(temporary) / uuid.uuid4().hex
                        with path.open("rb") as source, sample.open("xb") as target:
                            remaining = original[2]
                            while remaining:
                                if stop():
                                    raise Cancelled
                                chunk = source.read(min(1024 * 1024, remaining))
                                if not chunk:
                                    raise OSError("File shortened during scan")
                                target.write(chunk)
                                remaining -= len(chunk)
                            if source.read(1) or stamp(path) != original:
                                raise OSError("File changed during scan")
                        batch[sample.name] = (path, original)
                        total += original[2]
                    except OSError as exc:
                        if sample is not None:
                            sample.unlink(missing_ok=True)
                        incomplete += 1
                        report(f"Skipped {path}: {exc}")
                if not batch or stop():
                    continue
                options = ["--detect-pua"] if detect_pua else []
                result = run(self.scanner, [
                    f"--database={self.database}", "--no-summary",
                    "--max-filesize=0", f"--max-scansize={1 << 31}",
                    "--alert-exceeds-max=yes", "--alert-encrypted=yes",
                    "--scan-mail=yes", "--phishing-sigs=yes", "--phishing-scan-urls=yes",
                    *certificate_args(self.scanner), *options, temporary
                ], 1800 if total > BATCH_BYTES else 600, stop)
                verdicts = {}
                for line in result.stdout.splitlines():
                    match = re.fullmatch(r"(.*[\\/])?([a-f0-9]{32}): (.+)", line)
                    if match and match[2] in batch:
                        verdicts[match[2]] = match[3]
                found = any(item.endswith(" FOUND") for item in verdicts.values())
                engine_ok = result.returncode in (0, 1) and (result.returncode == 1) == found
                if not engine_ok:
                    report(f"Scanner did not complete the batch (exit {result.returncode}).")
                    report(result.stdout[-2000:])
                for name, (path, original) in batch.items():
                    if stop():
                        raise Cancelled
                    verdict = verdicts.get(name, "")
                    if verdict.startswith("Heuristics.Limits.Exceeded") and verdict.endswith(" FOUND"):
                        incomplete += 1
                        report(f"Incomplete scan of {path}: {verdict[:-6]}")
                        continue
                    if verdict.endswith(" FOUND"):
                        flagged += 1
                        report(f"Flagged {path}: {verdict[:-6]}")
                    elif not engine_ok or verdict != "OK":
                        incomplete += 1
                        report(f"No verified verdict for {path}")
                        continue
                    count += 1
                    if action:
                        try:
                            action(path, original, Path(temporary, name), verdict)
                        except OSError as exc:
                            incomplete += 1
                            report(f"Action failed for {path}: {exc}")
                if progress:
                    progress(count)
        if stop():
            raise Cancelled
        return count, flagged, incomplete

    def quarantine(self, path, original, sample, verdict):
        if not verdict.endswith(" FOUND"):
            return False
        if verdict.startswith(("PUA.", "Heuristics.Encrypted.", "Heuristics.Limits.Exceeded",
                               "Heuristics.Phishing.Email.")):
            return False
        if stamp(path) != original:
            raise OSError("File changed after the scan")
        item = self.vault / uuid.uuid4().hex
        item.mkdir()
        try:
            (item / "record.json").write_text(json.dumps({
                "path": str(path), "verdict": verdict[:-6]
            }), encoding="utf-8")
            path.rename(item / "payload.bin")
        except OSError:
            (item / "record.json").unlink(missing_ok=True)
            item.rmdir()
            raise
        if stamp(item / "payload.bin") != original:
            raise OSError(f"File changed while moving. Review quarantine item {item.name}")

        return True

    def records(self):
        for item in sorted(self.vault.iterdir()):
            if (item / "payload.bin").is_file():
                try:
                    record = json.loads((item / "record.json").read_text(encoding="utf-8"))
                    yield item, record
                except (ValueError, OSError, KeyError):
                    continue

    def restore(self, item, destination):
        # Windows rename fails if the destination exists.
        if os.name != "nt":
            raise OSError("Restore is available on Windows")
        stamp(destination.parent)
        (item / "payload.bin").rename(destination)
        (item / "record.json").unlink()
        item.rmdir()
