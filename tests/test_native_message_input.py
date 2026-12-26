"""Local native message-input regression, separate from WAN evidence."""

import hashlib
import ctypes
import ctypes.util
import sys
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from paraswap_lifecycle import Config, NativePreSigningBackend, TPC_ROOT
from preparation_context import account_like_digest, bitcoin_bip143_sighash
from test_preparation_context import bip143_native_p2wpkh


class NativeMessageInputTests(unittest.TestCase):
    def setUp(self):
        self.backend = NativePreSigningBackend()
        self.config = Config(
            participants=3,
            mode="batch-joint-presigning-batch-verification",
            preparation_digest="12" * 32,
            native_context_seed="34" * 32,
            native_message_digests=tuple(
                hashlib.sha256(bytes([i])).hexdigest() for i in range(5)
            ),
            base_port=28641,
        )

    def test_native_accepts_and_reads_back_ordered_distinct_digests(self):
        bitcoin = bitcoin_bip143_sighash(**bip143_native_p2wpkh()).hex()
        ethereum = account_like_digest(
            chain_id=11155111, nonce=0, sender=b"\x11" * 20, recipient=b"\x22" * 20,
            value=1, gas_limit=21000, gas_price=10**9, data=b"",
        ).hex()
        result = self.backend.execute_arc(0, replace(
            self.config, native_message_digests=(bitcoin, ethereum, *self.config.native_message_digests[2:]),
        ))
        self.assertTrue(result.accepted, result.error)
        self.assertEqual(result.preparation_digest, "12" * 32)

    def test_wrong_count_fails_before_starting_native(self):
        with self.assertRaises(ValueError):
            self.backend.execute_arc(0, replace(
                self.config, native_message_digests=("11" * 32,)))

    def test_wrong_width_fails_before_starting_native(self):
        with self.assertRaises(ValueError):
            self.backend.execute_arc(0, replace(
                self.config, native_message_digests=("11",) * 5))

    def test_bad_hex_fails_before_starting_native(self):
        with self.assertRaises(ValueError):
            self.backend.execute_arc(0, replace(
                self.config, native_message_digests=("zz" * 32,) * 5))

    def test_client_digest_mutation_rejected_by_server(self):
        original_run = subprocess.run
        with tempfile.NamedTemporaryFile() as mutated:
            values = list(self.config.native_message_digests)
            values[2] = "ff" * 32
            mutated.write(b"".join(bytes.fromhex(v) for v in values))
            mutated.flush()

            def run_mutated(command, **kwargs):
                command = list(command)
                command[command.index("--host-message-digests") + 1] = mutated.name
                return original_run(command, **kwargs)

            with patch("paraswap_lifecycle.subprocess.run", side_effect=run_mutated):
                result = self.backend.execute_arc(0, self.config)
            self.assertFalse(result.accepted)
            self.assertIn("rejected", result.error)

    def test_native_server_replays_without_persisting_nonce_scalars(self):
        original_popen = subprocess.Popen
        server_command = []
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "phases"

            def server_with_journal(command, **kwargs):
                command = list(command)
                if Path(command[0]).name == "preswap_server":
                    command.extend(["--phase-journal", str(journal)])
                    server_command[:] = command
                return original_popen(command, **kwargs)

            with patch("paraswap_lifecycle.subprocess.Popen", side_effect=server_with_journal):
                result = self.backend.execute_arc(0, self.config)
            self.assertTrue(result.accepted, result.error)
            nonce_records = list(journal.glob("*-00000000.phase"))
            self.assertEqual(nonce_records, [])
            self.assertGreaterEqual(len(list(journal.glob("*.phase"))), 8)
            for path in journal.glob("*.phase"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            requests, responses = {}, {}
            deadlines = set()
            for path in journal.glob("*.phase"):
                data = path.read_bytes()
                phase = int.from_bytes(data[40:48], "big")
                deadlines.add(int.from_bytes(data[48:56], "big"))
                request_size = int.from_bytes(data[56:64], "big")
                if 0x10000 <= phase < 0x20000:
                    requests[phase - 0x10000] = data[68:68 + request_size]
                elif 0x20000 <= phase < 0x30000:
                    responses[phase - 0x20000] = data[68 + request_size:]
            self.assertEqual(len(deadlines), 1)
            lib = ctypes.CDLL(ctypes.util.find_library("zmq"))
            lib.zmq_ctx_new.restype = ctypes.c_void_p
            lib.zmq_socket.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.zmq_socket.restype = ctypes.c_void_p
            lib.zmq_connect.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            lib.zmq_send.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            lib.zmq_recv.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            lib.zmq_setsockopt.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
            lib.zmq_close.argtypes = [ctypes.c_void_p]
            lib.zmq_ctx_term.argtypes = [ctypes.c_void_p]
            digest_file = Path(directory) / "messages.bin"
            digest_file.write_bytes(b"".join(bytes.fromhex(v) for v in self.config.native_message_digests))
            server_command[server_command.index("--host-message-digests") + 1] = str(digest_file)
            phase_order = (1, 3, 5)
            replies = {1: (2,), 3: (4,), 5: (8, 6)}

            def replay(crash_after=None, conflict=None, learn_after=None, abort_at=None,
                       order=phase_order, check_audit=True):
                command = list(server_command)
                if crash_after == 8:
                    command.extend(("--crash-after-phase", "status"))
                server = original_popen(command, cwd=TPC_ROOT,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                context = lib.zmq_ctx_new()
                sock = lib.zmq_socket(context, 5)  # ZMQ_DEALER
                timeout = ctypes.c_int(5000)
                for option in (27, 28):  # RCVTIMEO, SNDTIMEO
                    lib.zmq_setsockopt(sock, option, ctypes.byref(timeout), ctypes.sizeof(timeout))
                linger = ctypes.c_int(0)
                lib.zmq_setsockopt(sock, 17, ctypes.byref(linger), ctypes.sizeof(linger))
                try:
                    time.sleep(0.05)
                    self.assertEqual(lib.zmq_connect(sock,
                        f"ipc:///tmp/oasis-preswap-{self.config.base_port}.sock".encode()), 0)
                    for request_type in order:
                        request = requests[request_type]
                        if conflict == request_type:
                            request = request[:-1] + bytes([request[-1] ^ 1])
                        self.assertEqual(lib.zmq_send(sock, request, len(request), 0), len(request))
                        for reply_type in replies[request_type]:
                            if crash_after == reply_type == 8:
                                stdout, stderr = server.communicate(timeout=5)
                                self.assertEqual(server.returncode, 99, (stdout, stderr))
                                return
                            buffer = ctypes.create_string_buffer(65536)
                            size = lib.zmq_recv(sock, buffer, len(buffer), 0)
                            if size <= 0:
                                if server.poll() is None:
                                    server.kill()
                                stdout, stderr = server.communicate(timeout=5)
                                self.fail(
                                    f"missing response {reply_type} to {request_type} "
                                    f"at checkpoint {crash_after}: "
                                    f"rc={server.returncode}, {stdout!r}, {stderr!r}"
                                )
                            if request_type in (conflict, abort_at):
                                self.assertEqual(int.from_bytes(buffer.raw[8:12], "big"), 7)
                                server.communicate(timeout=5)
                                self.assertNotEqual(server.returncode, 0)
                                return
                            if learn_after is not None and reply_type in learn_after:
                                self.assertEqual(int.from_bytes(buffer.raw[8:12], "big"), reply_type)
                                responses[reply_type] = buffer.raw[:size]
                            else:
                                self.assertEqual(buffer.raw[:size], responses[reply_type])
                            if crash_after == reply_type:
                                server.kill()
                                server.communicate(timeout=5)
                                self.assertLess(server.returncode, 0)
                                return
                    stdout, _ = server.communicate(timeout=5)
                    self.assertEqual(server.returncode, 0)
                    audits = [line.split(b"\t") for line in stdout.splitlines()
                              if line.startswith(b"SERVER_VERIFIER_AUDIT\t")]
                    if not check_audit:
                        self.assertEqual(audits, [])
                        return
                    self.assertEqual(len(audits), 1)
                    # The recorded status frame contains the salts that the
                    # restored verifier must actually use and report.
                    status = responses[8]
                    self.assertEqual(audits[0][4].decode(), status[64:96].hex())
                    self.assertEqual(audits[0][5].decode(), status[96:128].hex())
                finally:
                    if server.poll() is None:
                        server.kill()
                    server.communicate()
                    lib.zmq_close(sock)
                    lib.zmq_ctx_term(context)

            replay()
            saved = {record.name: record.read_bytes() for record in journal.glob("*.phase")}
            replay(order=(3, 1, 1, 3, 3, 5))
            replay(order=(5,), check_audit=False)
            self.assertEqual(
                {record.name: record.read_bytes() for record in journal.glob("*.phase")},
                saved,
            )
            replay(order=(3,), conflict=3)
            self.assertEqual(len(list(journal.glob("*-00030001.phase"))), 1)
            for checkpoint in (2, 4, 8):
                replay(crash_after=checkpoint)
                replay()
            for request_type in (1, 3, 5):
                replay(conflict=request_type)
                replay()
            original_journal = journal
            for checkpoint, phases, suffix in (
                (2, {0x10001, 0x20002}, None),
                (4, {0x10001, 0x20002, 0x10003, 0x20004}, {8, 6}),
                (4, {0x10001, 0x20002, 0x10003, 0x20004,
                     0x10005}, {8, 6}),
            ):
                prefix = Path(directory) / f"prefix-{checkpoint}-{len(phases)}"
                prefix.mkdir(mode=0o700)
                for record in original_journal.glob("*.phase"):
                    raw = record.read_bytes()
                    if int.from_bytes(raw[40:48], "big") in phases | {0x30000}:
                        target = prefix / record.name
                        target.write_bytes(raw)
                        target.chmod(0o600)
                server_command[server_command.index("--phase-journal") + 1] = str(prefix)
                replay(crash_after=checkpoint)
                if suffix is None:
                    replay(abort_at=3)
                    replay(abort_at=3)
                    self.assertFalse(list(prefix.glob("*-00020004.phase")))
                    self.assertEqual(len(list(prefix.glob("*-00030001.phase"))), 1)
                    for record in prefix.glob("*.phase"):
                        self.assertIn(int.from_bytes(record.read_bytes()[48:56], "big"), deadlines)
                    continue
                replay(learn_after=suffix)
                replay()

            expired = Path(directory) / "expired"
            expired.mkdir(mode=0o700)
            for record in original_journal.glob("*.phase"):
                raw = bytearray(record.read_bytes())
                raw[48:56] = (int(time.time()) - 1).to_bytes(8, "big")
                target = expired / record.name
                target.write_bytes(raw)
                target.chmod(0o600)
            server_command[server_command.index("--phase-journal") + 1] = str(expired)
            evidence_before = {record.name: record.read_bytes() for record in expired.glob("*.phase")}
            replay(abort_at=1)
            self.assertEqual(
                {record.name: record.read_bytes() for record in expired.glob("*.phase")},
                evidence_before,
            )

    def test_all_native_modes_use_phase_journal(self):
        modes = (
            "reference-itemwise", "overlapped-independent-itemwise",
            "phase-coalesced-itemwise",
            "batch-joint-presigning-itemwise",
            "phase-coalesced-batch-verification",
            "batch-joint-presigning-batch-verification",
        )
        for offset, mode in enumerate(modes, 1):
            config = replace(self.config, mode=mode, base_port=28641 + offset * 10)
            with tempfile.TemporaryDirectory() as directory:
                journal = Path(directory) / "phases"
                original_popen = subprocess.Popen

                def start(command, **kwargs):
                    command = list(command)
                    if Path(command[0]).name == "preswap_server":
                        command.extend(["--phase-journal", str(journal)])
                    return original_popen(command, **kwargs)

                with patch("paraswap_lifecycle.subprocess.Popen", side_effect=start):
                    result = self.backend.execute_arc(0, config)
                self.assertTrue(result.accepted, (mode, result.error))
                self.assertGreater(len(list(journal.glob("*.phase"))), 0)


if __name__ == "__main__":
    unittest.main()
