"""Exercise native storage only; protocol restart requires a separate gate."""
import ctypes
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from prune_phase_journals import prune_directory

TPC = Path(__file__).resolve().parents[1] / "vendor/paraswap/two-party computation"


class NativePhaseJournalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        so = Path(cls.build.name) / "journal.so"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                        "-I", str(TPC / "include"), str(TPC / "src/phase_journal.c"),
                        "-o", str(so)], check=True)
        cls.lib = ctypes.CDLL(str(so))
        cls.lib.phase_journal_open.argtypes = [ctypes.c_char_p]
        cls.lib.phase_journal_store.argtypes = [ctypes.c_int, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t]
        cls.lib.phase_journal_load.argtypes = [ctypes.c_int, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        cls.free = ctypes.CDLL(None).free
        cls.free.argtypes = [ctypes.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "journal"
        self.fd = self.lib.phase_journal_open(str(self.path).encode())
        self.assertGreaterEqual(self.fd, 0)
        self.sid = b"a" * 32

    def tearDown(self):
        self.lib.phase_journal_close(self.fd)
        self.temp.cleanup()

    def store(self, request=b"init", state=b"private nonce and response"):
        return self.lib.phase_journal_store(self.fd, self.sid, 1, 100,
                    request, len(request), state, len(state))

    def load(self, request=b"init", now=99):
        output, size = ctypes.c_void_p(), ctypes.c_size_t()
        status = self.lib.phase_journal_load(self.fd, self.sid, 1, now,
            request, len(request), ctypes.byref(output), ctypes.byref(size))
        data = ctypes.string_at(output, size.value) if output.value else None
        self.free(output)
        return status, data

    def test_close_reopen_exact_replay(self):
        self.assertEqual(self.store(), 0)
        self.lib.phase_journal_close(self.fd)
        self.fd = self.lib.phase_journal_open(str(self.path).encode())
        self.assertEqual(self.load(), (1, b"private nonce and response"))
        self.assertEqual(self.store(), 0)

    def test_conflicts_and_expiry_fail_closed(self):
        self.assertEqual(self.store(), 0)
        self.assertEqual(self.store(state=b"different nonce"), -1)
        self.assertEqual(self.load(request=b"changed")[0], -1)
        self.assertEqual(self.load(now=100)[0], -1)
        self.assertEqual(self.load(now=101)[0], -1)

    def test_exclusive_owner(self):
        self.assertEqual(self.lib.phase_journal_open(str(self.path).encode()), -1)

    def test_python_pruning_interoperates_with_native_lock_and_retirement(self):
        self.assertEqual(self.store(), 0)
        result = prune_directory(self.path, mark_completed=True, now=101)
        self.assertEqual(result["status"], "active-lock")
        self.assertEqual(self.load(), (1, b"private nonce and response"))
        self.lib.phase_journal_close(self.fd)
        self.fd = -1
        result = prune_directory(self.path, mark_completed=True, now=99)
        self.assertEqual(result["status"], "retained-unexpired")
        self.fd = self.lib.phase_journal_open(str(self.path).encode())
        self.assertGreaterEqual(self.fd, 0)
        self.assertEqual(self.load(), (1, b"private nonce and response"))
        self.lib.phase_journal_close(self.fd)
        self.fd = -1
        result = prune_directory(self.path, now=100)
        self.assertEqual(result["status"], "retired")
        self.assertEqual(self.lib.phase_journal_open(str(self.path).encode()), -1)

    def test_permissions_and_corruption(self):
        self.assertEqual(self.store(), 0)
        record = next(self.path.glob("*.phase"))
        self.assertEqual(record.stat().st_mode & 0o777, 0o600)
        record.chmod(0o644)
        self.assertEqual(self.load()[0], -1)
        record.chmod(0o600)
        record.write_bytes(b"bad")
        self.assertEqual(self.load()[0], -1)
        self.assertEqual(self.store(), -1)

    def test_missing_record(self):
        self.assertEqual(self.load(), (0, None))

    def test_interrupted_publish_is_not_absent_state(self):
        pending = self.path / (self.sid.hex() + "-00000001.phase.pending")
        pending.write_bytes(b"partial secret state")
        pending.chmod(0o600)
        self.assertEqual(self.load()[0], -1)
        self.assertEqual(self.store(), -1)

    def test_symlink_record_is_rejected(self):
        record = self.path / (self.sid.hex() + "-00000001.phase")
        record.symlink_to(self.path / "missing")
        self.assertEqual(self.load()[0], -1)
        self.assertEqual(self.store(), -1)


if __name__ == "__main__":
    unittest.main()
