"""Safe extraction of untrusted ZIP uploads.

Defends against:
- zip-slip (``../`` or absolute paths escaping the destination)
- symlinks inside the archive
- zip bombs (total size, per-file compression ratio, file count)
- encrypted members and device/special files

Nothing in an upload is ever executed: scanners only read the files.
"""

from __future__ import annotations

import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class UnsafeArchive(ValueError):
    pass


@dataclass
class Limits:
    max_total_bytes: int = 1024 * 1024 * 1024
    max_files: int = 50_000
    max_ratio: int = 100
    chunk: int = 1024 * 1024


SKIP_DIRS = {".git", "node_modules", "__MACOSX"}


def _member_path(name: str) -> PurePosixPath:
    # Normalise Windows separators then reject anything that could escape.
    name = name.replace("\\", "/")
    p = PurePosixPath(name)
    if p.is_absolute() or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive(f"absolute path in archive: {name!r}")
    if any(part == ".." for part in p.parts):
        raise UnsafeArchive(f"path traversal in archive: {name!r}")
    return p


def safe_extract(zip_path: Path, dest: Path, limits: Limits | None = None) -> dict:
    """Extract ``zip_path`` into ``dest``. Returns stats. Raises UnsafeArchive."""
    limits = limits or Limits()
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)

    if not zipfile.is_zipfile(zip_path):
        raise UnsafeArchive("not a valid ZIP file")

    total = 0
    files = 0
    skipped = 0
    with zipfile.ZipFile(zip_path) as zf:
        members = zf.infolist()
        if len(members) > limits.max_files:
            raise UnsafeArchive(f"too many entries ({len(members)} > {limits.max_files})")

        for info in members:
            rel = _member_path(info.filename)
            if info.flag_bits & 0x1:
                raise UnsafeArchive(f"encrypted entry: {info.filename!r}")

            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise UnsafeArchive(f"symlink in archive: {info.filename!r}")
            if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) and stat.S_IFMT(mode) != 0:
                raise UnsafeArchive(f"special file in archive: {info.filename!r}")

            if any(part in SKIP_DIRS for part in rel.parts):
                skipped += 1
                continue

            target = (dest / rel).resolve()
            if target != dest and dest not in target.parents:
                raise UnsafeArchive(f"entry escapes destination: {info.filename!r}")

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if info.compress_size and info.file_size / max(info.compress_size, 1) > limits.max_ratio:
                raise UnsafeArchive(f"suspicious compression ratio for {info.filename!r}")

            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            # Count real bytes written, not the header's claim, which can lie.
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    buf = src.read(limits.chunk)
                    if not buf:
                        break
                    written += len(buf)
                    total += len(buf)
                    if total > limits.max_total_bytes:
                        out.close()
                        os.unlink(target)
                        raise UnsafeArchive("extracted size limit exceeded")
                    out.write(buf)
            os.chmod(target, 0o644)
            files += 1

    return {"files": files, "bytes": total, "skipped": skipped}
