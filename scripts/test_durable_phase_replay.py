#!/usr/bin/env python3
"""Verify phase replay after the OASIS server process is restarted."""

from __future__ import annotations

import subprocess
import struct
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from paraswap_lifecycle import OasisLinearBackend, OASIS_TRANSPORT
from test_mtls_rejection import wait_for_listener


ROOT = Path(__file__).resolve().parents[1]


def transport_binary() -> str:
    return os.environ.get("OASIS_TRANSPORT_BIN", str(OASIS_TRANSPORT))


def start_server(backend: OasisLinearBackend, port: int,
                 journal: Path,
                 allow_phase_close: bool = False) -> subprocess.Popen[str]:
    command = [
            transport_binary(), "server", "--bind", "127.0.0.1",
            "--port", str(port), "--threads", "2",
            "--io-timeout-seconds", "10", "--replay-journal", str(journal),
            "--tls", "--mutual-tls",
            "--cert", str(backend.pki_dir / "server.crt"),
            "--key", str(backend.pki_dir / "server.key"),
            "--ca", str(backend.pki_dir / "ca.crt"),
        ]
    if allow_phase_close:
        command.append("--allow-phase-close")
    return subprocess.Popen(
        command,
        cwd=ROOT / "vendor" / "oasis-linear",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def run_client(backend: OasisLinearBackend, port: int,
               journal: Path, transcript: Path,
               phase: int = 0, expected_records: int = 3,
               expect_failure: bool = False) -> None:
    result = subprocess.run(
        [
            transport_binary(), "client", "--host", "127.0.0.1",
            "--port", str(port), "--n-values", "3",
            "--variants", "persistent-sequential", "--trials", "1",
            "--warmup", "0", "--pairs", "1", "--threads", "1",
            "--io-timeout-seconds", "10", "--durable-replay-probe",
            str(transcript),
            "--durable-replay-phase", str(phase),
            "--tls", "--mutual-tls",
            "--cert", str(backend.pki_dir / "client.crt"),
            "--key", str(backend.pki_dir / "client.key"),
            "--ca", str(backend.pki_dir / "ca.crt"),
            "--server-name", "127.0.0.1", "--campaign-id",
            "durable-phase-replay", "--route", "loopback",
        ],
        cwd=ROOT / "vendor" / "oasis-linear",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if expect_failure:
        if result.returncode == 0:
            raise AssertionError("expired durable replay was accepted")
        return
    if result.returncode != 0:
        raise AssertionError(
            f"durable replay client failed journal={journal.name} "
            f"phase={phase} rc={result.returncode}: "
            f"{result.stdout} {result.stderr}"
        )
    if "durable_replay_probe=pass" not in result.stdout:
        raise AssertionError("durable replay success marker missing")
    if len(list(journal.glob("*.journal"))) != expected_records:
        raise AssertionError(
            f"expected {expected_records} durable records, found "
            f"{len(list(journal.glob('*.journal')))}"
        )


def stop_server(server: subprocess.Popen[str]) -> None:
    if server.poll() is None:
        server.terminate()
    try:
        stdout, stderr = server.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        server.kill()
        stdout, stderr = server.communicate()
    if stderr:
        print(f"durable replay server stderr: {stderr}", file=sys.stderr)


def main() -> int:
    backend = OasisLinearBackend()
    port = 23993
    with tempfile.TemporaryDirectory(prefix="oasis-durable-replay-") as temp:
        root = Path(temp)
        for index, phase in enumerate((1, 2, 3)):
            journal = root / f"journal-{phase}"
            transcript = root / f"transcript-{phase}.bin"
            service_port = port + index
            server = start_server(
                backend, service_port, journal, allow_phase_close=True
            )
            try:
                wait_for_listener(service_port, server)
                run_client(
                    backend, service_port, journal, transcript,
                    phase=phase, expected_records={1: 1, 2: 2, 3: 3}[phase],
                )
            finally:
                stop_server(server)
            time.sleep(0.1)
            server = start_server(backend, service_port, journal)
            try:
                wait_for_listener(service_port, server)
                run_client(
                    backend, service_port, journal, transcript,
                    expected_records=3,
                )
            finally:
                stop_server(server)
        expired_journal = root / "journal-3"
        expired_transcript = root / "transcript-3.bin"
        for record in expired_journal.glob("*.journal"):
            data = bytearray(record.read_bytes())
            # OASISRP2: magic (8), type (1), expiry (u64, native-endian).
            data[9:17] = struct.pack("=Q", 0)
            record.write_bytes(data)
        server = start_server(backend, port + 3, expired_journal)
        try:
            wait_for_listener(port + 3, server)
            run_client(
                backend, port + 3, expired_journal, expired_transcript,
                expect_failure=True,
            )
        finally:
            stop_server(server)
        # A restart must preserve the conflict decision as well as exact
        # replay. Mutating the recorded final request must not be accepted.
        conflict_journal = root / "journal-conflict"
        conflict_transcript = root / "transcript-conflict.bin"
        server = start_server(backend, port + 4, conflict_journal,
                              allow_phase_close=True)
        try:
            wait_for_listener(port + 4, server)
            run_client(
                backend, port + 4, conflict_journal, conflict_transcript,
                phase=3, expected_records=3,
            )
        finally:
            stop_server(server)
        mutated = bytearray(conflict_transcript.read_bytes())
        mutated[-1] ^= 1
        conflict_transcript.write_bytes(mutated)
        server = start_server(backend, port + 4, conflict_journal)
        try:
            wait_for_listener(port + 4, server)
            run_client(
                backend, port + 4, conflict_journal, conflict_transcript,
                expect_failure=True,
            )
        finally:
            stop_server(server)
        secrets = [path.read_bytes() for path in root.glob("*/server.secret")]
        assert len(secrets) >= 2 and len(set(secrets)) == len(secrets), (
            "independent journals must use independent random secrets"
        )
        secret_path = conflict_journal / "server.secret"
        assert secret_path.stat().st_mode & 0o077 == 0
        original_secret = secret_path.read_bytes()
        for failure in ("missing", "truncated", "public", "symlink"):
            secret_path.unlink(missing_ok=True)
            if failure == "symlink":
                secret_path.symlink_to(conflict_transcript)
            elif failure != "missing":
                secret_path.write_bytes(
                    original_secret[:4] if failure == "truncated" else original_secret
                )
                secret_path.chmod(0o644 if failure == "public" else 0o600)
            server = start_server(backend, port + 4, conflict_journal)
            try:
                stdout, stderr = server.communicate(timeout=10)
                assert server.returncode != 0, (failure, stdout, stderr)
                assert "secret" in stderr.lower(), (failure, stderr)
            finally:
                stop_server(server)
        secret_path.unlink()
        secret_path.write_bytes(original_secret)
        secret_path.chmod(0o600)
    print("durable phase replay and protected restart secret: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
