#!/usr/bin/env python3
"""Retire completed native worker journals only after every record expires.

Directory locks interoperate with phase_journal_open().  Retirement leaves a
permanent namespace tombstone, so deletion of secret-bearing records cannot
turn an old SID namespace back into an unused one.  Pending or unknown state
is retained and rejected for operator inspection.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import struct
import time
from pathlib import Path

RECORD = re.compile(r"([0-9a-f]{64})-([0-9a-f]{8})\.phase\Z")
HEADER = struct.Struct(">8s32sQQQI")
MAX_BYTES = 64 * 1024 * 1024
COMPLETED = b"OASIS-COMPLETED-STAGE-v1\n"
RETIRED = b"OASIS-RETIRED-NAMESPACE-v1\n"


def private_directory(path: Path, *, create: bool = False,
                      root_names_only: bool = False) -> int:
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    metadata = os.fstat(fd)
    # The parent contains public namespace names only. Secret-bearing worker
    # directories always retain the stricter owner-only permission check.
    forbidden_permissions = 0o022 if root_names_only else 0o077
    if metadata.st_uid != os.getuid() or metadata.st_mode & forbidden_permissions:
        os.close(fd)
        raise RuntimeError(f"phase journal requires an owner-only directory: {path}")
    return fd


def read_file(fd: int, name: str, *, header_only: bool = False) -> tuple[bytes, int]:
    file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        metadata = os.fstat(file_fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077 or metadata.st_nlink != 1):
            raise RuntimeError(f"unsafe phase journal record: {name}")
        limit = HEADER.size if header_only else 128
        data = os.read(file_fd, limit)
        return data, metadata.st_size
    finally:
        os.close(file_fd)


def publish_marker(fd: int, name: str, content: bytes) -> None:
    try:
        file_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    except FileExistsError:
        data, size = read_file(fd, name)
        if data != content or size != len(content):
            raise RuntimeError(f"invalid phase journal marker: {name}")
        # A prior attempt may have made the marker visible before fsync failed.
        # Re-sync both its bytes and directory entry before deleting records.
        file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=fd)
        try:
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
        os.fsync(fd)
        return
    try:
        if os.write(file_fd, content) != len(content):
            raise RuntimeError(f"incomplete phase journal marker: {name}")
        os.fsync(file_fd)
    finally:
        os.close(file_fd)
    os.fsync(fd)


def prune_directory(path: Path, *, mark_completed: bool = False,
                    now: int | None = None) -> dict[str, object]:
    """All-or-nothing eligibility check; never remove a live namespace."""
    now = int(time.time()) if now is None else now
    fd = private_directory(path)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"path": str(path), "status": "active-lock", "removed_records": 0}
        names = os.listdir(fd)
        records: list[str] = []
        latest_expiry = 0
        for name in names:
            if name in (".completed", ".retired"):
                expected = COMPLETED if name == ".completed" else RETIRED
                data, size = read_file(fd, name)
                if data != expected or size != len(expected):
                    raise RuntimeError(f"invalid phase journal marker: {name}")
                continue
            match = RECORD.fullmatch(name)
            if not match:
                raise RuntimeError(f"uncertain or unknown phase journal state: {name}")
            data, size = read_file(fd, name, header_only=True)
            if len(data) != HEADER.size:
                raise RuntimeError(f"truncated phase journal: {name}")
            magic, sid, phase, expiry, request_size, state_size = HEADER.unpack(data)
            if (magic != b"OASISPH1" or sid.hex() != match[1]
                    or phase != int(match[2], 16) or expiry == 0
                    or request_size > MAX_BYTES or state_size > MAX_BYTES
                    or size != HEADER.size + request_size + state_size):
                raise RuntimeError(f"invalid phase journal header: {name}")
            records.append(name)
            latest_expiry = max(latest_expiry, expiry)
        if mark_completed:
            publish_marker(fd, ".completed", COMPLETED)
        if not mark_completed and ".completed" not in names:
            return {"path": str(path), "status": "incomplete-stage", "removed_records": 0}
        if latest_expiry > now:
            return {"path": str(path), "status": "retained-unexpired",
                    "removed_records": 0, "latest_expiry": latest_expiry}
        # Publish the tombstone before deleting anything. A crash during prune
        # leaves a retired namespace, never an apparently fresh nonce store.
        publish_marker(fd, ".retired", RETIRED)
        for name in records:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
        return {"path": str(path), "status": "retired",
                "removed_records": len(records), "latest_expiry": latest_expiry}
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="owner-controlled worker-journal root")
    args = parser.parse_args()
    root_fd = private_directory(args.root, root_names_only=True)
    try:
        paths = sorted(os.listdir(root_fd))
        reports = [prune_directory(args.root / name) for name in paths]
    finally:
        os.close(root_fd)
    print(json.dumps(reports, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
