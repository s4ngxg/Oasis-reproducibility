#!/usr/bin/env python3
"""Measure the reconstructed SLAS Swap Lock and native BJP on local CURVE/TCP."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import socket
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from run_cloud_campaign import ZAP_DOMAIN, parse_fields, source_digest
from run_native_handoff import memory_file


ROOT = Path(__file__).resolve().parents[1]
TPC = ROOT / "vendor" / "paraswap" / "two-party computation"
BIN = TPC / "bin"
SLAS = "slas-fig9-swap-lock"
OASIS = "batch-joint-presigning-batch-verification"
METHODS = (SLAS, OASIS)
TIMEOUT = 15


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def one_line(stdout: str, tag: str) -> list[str]:
    matches = [line.split("\t") for line in stdout.splitlines() if line.startswith(tag + "\t")]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {tag} record")
    return matches[0]


def parse_slas(stdout: str, role: str, count: int) -> dict:
    _, observed, items, verified, wall, inclusive, sent, received, setup = one_line(
        stdout, "SLAS_SWAP_LOCK")
    m = (count + 1) // 2
    request, response = 64 + 33 + 97 * count, 64 + 65 * (count - m)
    expected = (m, response, request) if role == "server" else (count - m, request, response)
    if (observed != role or int(items) != count or
            (int(verified), int(sent), int(received)) != expected or
            int(setup) != 64 + 33 * (count + 1) or not 0 < int(wall) <= int(inclusive)):
        raise ValueError("SLAS role, verification count, timing, or wire length mismatch")
    return {
        "wall_ns": int(wall), "public_setup_and_swap_lock_ns": int(inclusive),
        "verified_items": int(verified), "sent_frames": 1, "received_frames": 1,
        "sent_bytes": int(sent), "received_bytes": int(received),
        "setup_sent_frames": 1, "setup_received_frames": 1,
        "setup_bytes_per_direction": int(setup),
    }


def parse_slas_swap(stdout: str, role: str, count: int) -> dict:
    _, observed, items, adapted, verified, extracted, wall, sent, received = one_line(stdout, "SLAS_SWAP")
    m = (count + 1) // 2
    outgoing, incoming = (m, count - m) if role == "server" else (count - m, m)
    if (observed != role or int(items) != count or int(wall) <= 0
            or (int(adapted), int(verified), int(extracted)) != (outgoing, incoming, int(role == "server"))
            or (int(sent), int(received)) != (64 + 65 * outgoing, 64 + 65 * incoming)):
        raise ValueError("SLAS Swap role, adaptation, extraction, timing, or wire length mismatch")
    return {
        "wall_ns": int(wall), "adapted_items": outgoing, "verified_signatures": incoming,
        "extracted_witness": role == "server",
        "sent_frames": 1, "received_frames": 1, "sent_bytes": int(sent), "received_bytes": int(received),
    }


def parse_oasis(stdout: str, role: str, count: int, messages: bytes) -> dict:
    line = one_line(stdout, "RESULT" if role == "client" else "SERVER_RESULT")
    if line[1:4] != [OASIS, "0", str(count)] or (role == "server" and int(line[4]) != 1):
        raise ValueError("BJP role, mode or completed parent count mismatch")
    data = parse_fields(stdout, role)
    expected = (3, 4) if role == "client" else (4, 3)
    if (data["sent_frames"], data["received_frames"]) != expected:
        raise ValueError("BJP frame count mismatch")
    if role == "client":
        observed = [row.split("\t")[1:] for row in stdout.splitlines()
                    if row.startswith("HOST_MESSAGE_DIGEST\t")]
        if observed != [[str(i), messages[32 * i:32 * (i + 1)].hex()] for i in range(count)]:
            raise ValueError("BJP did not consume the expected message vector")
    else:
        data["wall_ns"] = data["protocol_wall_ns"]
    return data


def wait_listener(process: subprocess.Popen, port: int) -> None:
    """Wait for the loopback LISTEN socket without adding a peer connection."""
    endpoint = f"0100007F:{port:04X}"
    until = time.monotonic() + 5
    while time.monotonic() < until:
        if process.poll() is not None:
            _, error = process.communicate()
            raise RuntimeError(f"server terminated before listening: {error}")
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[1] == endpoint and fields[3] == "0A":
                return
        time.sleep(0.01)
    raise TimeoutError("native loopback listener did not start")


def exchange(method: str, root: Path, messages: bytes, trial: int,
             fault: str | None = None, with_swap: bool = False,
             provision: tuple[bytes, bytes, bytes] | None = None) -> dict:
    count = len(messages) // 32
    path = root / "messages"
    path.write_bytes(messages)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    if provision is not None and (method != SLAS or len(provision[2]) != 2 * count * 33):
        raise ValueError("wrong SLAS local provisioning context")
    if fault == "fixture-key" and provision is None:
        raise ValueError("fixture-key control requires an admitted keybook")
    binding = b"" if provision is None else provision[2]
    context = hashlib.sha256(b"OASIS-LOCAL-SLAS-STUDY-v1" + messages + binding).hexdigest()
    common = [
        "--port", str(port), "--transport", "tcp", "--count", str(count),
        "--context-participants", str((count + 1) // 2), "--execution-id", str(trial + 1),
        "--context-seed-hex", context, "--host-message-digests", str(path),
        "--completion-retries", "0", "--io-timeout-ms", "750" if fault == "fixture-key" else "10000",
        "--zap-domain", ZAP_DOMAIN,
    ]
    auth = root / "auth"
    if method == SLAS:
        commands = {role: [str(BIN / "slas_swap_lock"), role + ("-swap" if with_swap else "")]
                    for role in ("client", "server")}
    else:
        commands = {role: [str(BIN / f"preswap_{role}"), "--mode", OASIS]
                    for role in ("client", "server")}
    commands["server"] += common + [
        "--bind", "127.0.0.1", "--curve-secret-key", str(auth / "responder_secret.key"),
        "--curve-allowed-client-key", str(auth / "initiator_public.key"),
    ]
    commands["client"] += common + [
        "--host", "127.0.0.1", "--curve-secret-key", str(auth / "initiator_secret.key"),
        "--curve-public-key", str(auth / "initiator_public.key"),
        "--curve-server-key", str(auth / "responder_public.key"),
    ]
    if method == OASIS:
        commands["server"] += ["--phase-journal", str(root / f"journal-{trial}")]
    if fault == "request":
        commands["client"] += ["--inject-bad-final"]
    elif fault == "response":
        commands["server"] += ["--inject-bad-server-partial"]
    elif fault == "digest":
        alt = root / "wrong-messages"
        alt.write_bytes(bytes([messages[0] ^ 1]) + messages[1:])
        server = commands["server"]
        server[server.index("--host-message-digests") + 1] = str(alt)
    elif fault in ("swap-client", "swap-server"):
        commands[fault.removeprefix("swap-")] += ["--inject-bad-open"]
    captures = {}
    with contextlib.ExitStack() as leases:
        inherited = {"client": (), "server": ()}
        if provision:
            book = provision[2]
            if fault == "fixture-key":
                book = bytes([book[0] ^ 1]) + book[1:]
            keybook = leases.enter_context(memory_file("slas-admitted-keybook", book, sealed=True))
            for role, vector in zip(("client", "server"), provision[:2]):
                keyfd = leases.enter_context(memory_file(f"slas-{role}-keys", vector, sealed=True))
                commands[role] += ["--host-address-keys-fd", str(keyfd), "--host-statements", f"/proc/self/fd/{keybook}"]
                inherited[role] = (keyfd, keybook)
                if with_swap:
                    captures[role] = leases.enter_context(memory_file(f"slas-{role}-signed-vector"))
                    commands[role] += ["--host-output-fd", str(captures[role])]
                    inherited[role] += (captures[role],)
        with subprocess.Popen(commands["server"], cwd=TPC, pass_fds=inherited["server"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
            try:
                wait_listener(server, port)
                client = subprocess.run(commands["client"], cwd=TPC, capture_output=True,
                                        text=True, timeout=TIMEOUT, pass_fds=inherited["client"])
                stdout, stderr = server.communicate(timeout=TIMEOUT)
            finally:
                if server.poll() is None:
                    server.kill()
                    server.communicate()
            if client.returncode == 0 and server.returncode == 0:
                signed_vectors = {role: os.pread(fd, count * 65, 0) for role, fd in captures.items()}
    if fault:
        if client.returncode != 1 or server.returncode != (0 if fault in ("response", "swap-server") else 1):
            raise AssertionError(f"{fault} negative control reached the wrong outcome")
        if fault in ("swap-client", "swap-server"):
            parse_slas(client.stdout, "client", count)
            parse_slas(stdout, "server", count)
            if "SLAS_SWAP\tclient\t" in client.stdout or (
                fault == "swap-client" and "SLAS_SWAP\tserver\t" in stdout
            ):
                raise AssertionError(f"{fault} negative control emitted invalid Swap completion")
        elif "SLAS_SWAP_LOCK\tclient\t" in client.stdout:
            raise AssertionError(f"{fault} negative control emitted invalid Swap Lock completion")
        return {}
    if client.returncode or server.returncode:
        raise RuntimeError(f"{method} failed, client={client.stderr!r}, server={stderr!r}")
    outputs = {"client": client.stdout, "server": stdout}
    rows = {role: (parse_slas(value, role, count) if method == SLAS
                   else parse_oasis(value, role, count, messages)) for role, value in outputs.items()}
    for caller, peer in (("client", "server"), ("server", "client")):
        if rows[caller]["sent_bytes"] != rows[peer]["received_bytes"]:
            raise ValueError(f"{method} byte accounting differs between roles")
    if method == SLAS and with_swap:
        for role, output in outputs.items():
            rows[role]["swap"] = parse_slas_swap(output, role, count)
        for caller, peer in (("client", "server"), ("server", "client")):
            if rows[caller]["swap"]["sent_bytes"] != rows[peer]["swap"]["received_bytes"]:
                raise ValueError("SLAS Swap byte accounting differs between roles")
        if captures:
            for role, vector in signed_vectors.items():
                if len(vector) != rows[role]["swap"]["verified_signatures"] * 65:
                    raise ValueError("exported signature vector size does not match the verified peer group")
            rows["fixture_signatures"] = signed_vectors
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--items", default="5,9,15,31")
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--include-slas-swap", action="store_true",
                        help="separately time the SLAS Figure 10 witness flow over TCP (not settlement)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        counts = [int(value) for value in args.items.split(",")]
    except ValueError:
        parser.error("--items must be comma-separated integers")
    if len(counts) != len(set(counts)) or any(k not in range(3, 128, 2) for k in counts):
        parser.error("--items must contain distinct odd counts between 3 and 127")
    if args.trials < 1 or args.warmup < 0 or args.output.exists() or args.output.is_symlink():
        parser.error("invalid trial counts or output already exists")
    started = datetime.now(timezone.utc).isoformat()
    samples = []
    with tempfile.TemporaryDirectory(prefix="oasis-slas-study-") as directory:
        root = Path(directory)
        subprocess.run([str(BIN / "curve_keygen"), str(root / "auth")],
                       check=True, capture_output=True, text=True)
        for fault in ("request", "response", "digest"):
            exchange(SLAS, root, bytes(range(160)), 0, fault=fault)
        if args.include_slas_swap:
            for fault in ("swap-client", "swap-server"):
                exchange(SLAS, root, bytes(range(160)), 0, fault=fault, with_swap=True)
        index = 1
        for count in counts:
            for trial in range(-args.warmup, args.trials):
                messages = b"".join(hashlib.sha256(f"{count}/{trial}/{i}".encode("ascii")).digest()
                                    for i in range(count))
                for position in range(len(METHODS)):
                    method = METHODS[(trial + position) % len(METHODS)]
                    rows = exchange(method, root, messages, index, with_swap=args.include_slas_swap)
                    index += 1
                    if trial >= 0:
                        samples.append({
                            "items": count, "trial": trial, "position": position,
                            "method": method, "ordered_message_sha256": hashlib.sha256(messages).hexdigest(),
                            **rows,
                        })
    summary = []
    for count in counts:
        for method in METHODS:
            rows = [r["client"] for r in samples if (r["items"], r["method"]) == (count, method)]
            summary.append({
                "items": count, "method": method, "trials": len(rows),
                "median_client_phase_ns": statistics.median(r["wall_ns"] for r in rows),
                "phase_bytes_in_both_directions": rows[0]["sent_bytes"] + rows[0]["received_bytes"],
                "phase_frames_in_both_directions": rows[0]["sent_frames"] + rows[0]["received_frames"],
                "median_including_slas_setup_ns": (
                    statistics.median(r["public_setup_and_swap_lock_ns"] for r in rows)
                    if method == SLAS else None
                ),
            })
            if method == SLAS and args.include_slas_swap:
                summary[-1]["median_client_swap_witness_flow_ns"] = statistics.median(
                    r["swap"]["wall_ns"] for r in rows)
    sources = [Path(__file__), TPC / "src/slas_swap_lock.c", TPC / "src/slas_sritl.c",
               TPC / "include/slas_sritl.h", TPC / "src/CMakeLists.txt"]
    report = {
        "schema": "oasis-slas-swap-lock-loopback-v1",
        "started_utc": started, "platform": platform.platform(),
        "scope": "Component comparison, not equivalent phase functionality or full swap latency.",
        "parameters": {"curve": "secp256k1", "backend": "RELIC", "message_bytes": 32,
                       "transport": "fresh ZeroMQ CURVE over loopback TCP", "pairs": 1,
                       "trials": args.trials, "warmup": args.warmup},
        "slas": {
            "source": "Wang et al., DOI 10.1109/TIFS.2026.3707794, Figures 7 and 9",
            "workload": "m=(k+1)/2 and m_tilde=(k-1)/2, verifies each group's locked signatures once",
            "setup": "Synthetic input-provisioning exchange for nonce points and key shares; not Assets Lock.",
            "encoding": "33-byte RELIC compressed points and fixed 32-byte scalars.",
        },
        "bjp": {
            "workload": "One ordered k-item vector, with native partial/full verification and terminal DONE.",
            "durability": "Native phase journal enabled; SLAS reconstruction has no comparable journal.",
            "encoding": "Existing native BJP wire format, including its implementation-specific scalar width.",
        },
        "limitations": [
            "SLAS phase timing starts on a connected socket after public setup; its inclusive time is separate.",
            "SLAS carries fixed 32-byte message digests instead of serialized chain transactions.",
            "Different verification workloads, phase boundaries and failure semantics.",
            "No VTKR, settlement, public-chain or WAN latency is measured.",
        ],
        "negative_controls": ["mutated partial", "mutated recovered lock", "mismatched transaction digest"],
        "source_sha256": {str(path.relative_to(ROOT)): sha256(path) for path in sources},
        "bjp_source_sha256": source_digest(),
        "binary_sha256": {name: sha256(BIN / name)
                          for name in ("slas_swap_lock", "preswap_client", "preswap_server")},
        "summary": summary, "samples": samples,
    }
    if args.include_slas_swap:
        report["slas"]["swap_witness_flow"] = (
            "Figure 10 adapted signatures and witness extraction over authenticated TCP; not ledger broadcast."
        )
        report["negative_controls"] += ["mutated initiator settlement signature", "mutated responder settlement signature"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"wrote {len(samples)} samples to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
