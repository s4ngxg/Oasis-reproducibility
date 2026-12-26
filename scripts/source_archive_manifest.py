#!/usr/bin/env python3
"""Generate or verify SHA-256 coverage of the exact source archive bytes."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import tarfile
import tempfile
from pathlib import Path


MANIFEST = "SOURCE_SHA256SUMS.txt"


def safe_relative(name: str) -> str:
    if (not name or name.startswith("/") or
            any(part in {"", ".", ".."} for part in name.split("/")) or
            any(ord(char) < 32 for char in name) or "\\" in name):
        raise ValueError(f"unsafe archive/manifest path: {name!r}")
    return name


def parse_manifest(contents: bytes) -> dict[str, str]:
    entries = {}
    for line in contents.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?(.+)", line)
        if not match:
            raise ValueError("invalid source manifest row")
        digest, name = match.groups()
        name = safe_relative(name)
        if name == MANIFEST or name in entries:
            raise ValueError(f"self-reference or duplicate manifest entry: {name}")
        entries[name] = digest
    if not entries:
        raise ValueError("empty source manifest")
    return entries


def snapshot(archive: Path, base: str) -> tuple[dict[str, str], bytes | None]:
    if "/" in safe_relative(base):
        raise ValueError("archive root must be one directory name")
    digests = {}
    contents = None
    seen = set()
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            name = safe_relative(member.name.rstrip("/") if member.isdir() else member.name)
            if name in seen:
                raise ValueError(f"duplicate archive entry: {name}")
            seen.add(name)
            if name != base and not name.startswith(base + "/"):
                raise ValueError(f"archive entry outside root: {name}")
            if member.isdir():
                continue
            if not member.isreg() or name == base:
                raise ValueError(f"non-regular source file: {name}")
            relative = name[len(base) + 1:]
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError(f"unreadable archive member: {name}")
            with source:
                if relative == MANIFEST:
                    if member.size > 1024 * 1024:
                        raise ValueError("oversized source manifest")
                    contents = source.read()
                else:
                    digest = hashlib.sha256()
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                    digests[relative] = digest.hexdigest()
    if not digests:
        raise ValueError("empty source archive")
    return digests, contents


def verify(digests: dict[str, str], contents: bytes | None) -> None:
    if contents is None:
        raise ValueError("missing source manifest; run make source-manifest")
    entries = parse_manifest(contents)
    missing = sorted(set(digests) - set(entries))
    extra = sorted(set(entries) - set(digests))
    changed = sorted(name for name in set(entries) & set(digests)
                     if entries[name] != digests[name])
    if missing or extra or changed:
        raise ValueError(
            "source manifest mismatch; run make source-manifest; "
            f"unlisted={missing}, absent={extra}, changed={changed}"
        )


def write_manifest(output: Path, digests: dict[str, str]) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=output.name + ".", dir=output.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as target:
            for name in sorted(digests):
                target.write(f"{digests[name]}  ./{name}\n")
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, output)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--root", required=True)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args()
    try:
        digests, contents = snapshot(args.archive, args.root)
        if args.write is not None:
            write_manifest(args.write, digests)
            print(f"wrote={args.write}\nentries={len(digests)}")
        else:
            verify(digests, contents)
            print(f"source archive manifest: PASS ({len(digests)} files)")
    except (OSError, ValueError, UnicodeError, tarfile.TarError) as error:
        parser.exit(1, f"error: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
