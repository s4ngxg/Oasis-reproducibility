import fcntl
import os
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from prune_phase_journals import HEADER, MAX_BYTES, prune_directory, publish_marker, RETIRED


class PhaseJournalPruningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name) / "journal"
        self.directory.mkdir(mode=0o700)

    def tearDown(self):
        self.temp.cleanup()

    def record(self, ordinal=0, expiry=100):
        sid = ordinal.to_bytes(32, "big")
        name = f"{sid.hex()}-00000000.phase"
        path = self.directory / name
        path.write_bytes(HEADER.pack(b"OASISPH1", sid, 0, expiry, 3, 5) + b"reqstate")
        path.chmod(0o600)
        return path

    def test_unexpired_namespace_is_not_partially_pruned(self):
        first = self.record(0, 50)
        second = self.record(1, 100)
        result = prune_directory(self.directory, mark_completed=True, now=99)
        self.assertEqual(result["status"], "retained-unexpired")
        self.assertTrue(first.exists() and second.exists())
        result = prune_directory(self.directory, now=100)
        self.assertEqual(result["status"], "retired")
        self.assertEqual(result["removed_records"], 2)
        self.assertTrue((self.directory / ".retired").exists())

    def test_incomplete_stage_is_never_pruned(self):
        path = self.record()
        result = prune_directory(self.directory, now=100)
        self.assertEqual(result["status"], "incomplete-stage")
        self.assertTrue(path.exists())

    def test_directory_lock_preserves_records(self):
        path = self.record()
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(prune_directory(self.directory, mark_completed=True,
                                            now=100)["status"], "active-lock")
            self.assertTrue(path.exists())
            self.assertFalse((self.directory / ".completed").exists())
        finally:
            os.close(fd)

    def test_pending_and_malformed_records_are_retained(self):
        path = self.record()
        pending = self.directory / (path.name + ".pending")
        pending.write_bytes(b"uncertain")
        with self.assertRaisesRegex(RuntimeError, "uncertain"):
            prune_directory(self.directory, mark_completed=True, now=100)
        self.assertTrue(path.exists() and pending.exists())
        pending.unlink()
        path.write_bytes(b"truncated")
        with self.assertRaisesRegex(RuntimeError, "truncated"):
            prune_directory(self.directory, mark_completed=True, now=100)
        self.assertTrue(path.exists())

    def test_invalid_header_and_oversized_state_are_rejected(self):
        for header in (
            HEADER.pack(b"OASISPH1", b"x" * 32, 0, 100, 3, 5),
            HEADER.pack(b"OASISPH1", b"\0" * 32, 0, 100, 3, MAX_BYTES + 1),
        ):
            path = self.record()
            path.write_bytes(header + b"reqstate")
            with self.assertRaisesRegex(RuntimeError, "invalid"):
                prune_directory(self.directory, mark_completed=True, now=100)
            self.assertTrue(path.exists())

    def test_symlink_directory_or_record_does_not_mutate_target(self):
        path = self.record()
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.directory)
        with self.assertRaises(OSError):
            prune_directory(link, mark_completed=True, now=100)
        self.assertTrue(path.exists())
        path.unlink()
        path.symlink_to(link / "unknown")
        with self.assertRaises(OSError):
            prune_directory(self.directory, mark_completed=True, now=100)
        self.assertTrue(path.is_symlink())

    def test_public_directory_is_not_silently_chmodded(self):
        self.directory.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "owner-only"):
            prune_directory(self.directory, now=100)
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o755)

    def test_cli_allows_readable_root_but_not_writable_root(self):
        root = Path(self.temp.name)
        root.chmod(0o755)
        self.record()
        prune_directory(self.directory, mark_completed=True, now=99)
        script = Path(__file__).resolve().parents[1] / "scripts/prune_phase_journals.py"
        result = subprocess.run([sys.executable, str(script), str(root)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.directory / ".retired").is_file())
        root.chmod(0o777)
        result = subprocess.run([sys.executable, str(script), str(root)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(root.stat().st_mode & 0o777, 0o777)

    def test_retirement_is_idempotent(self):
        self.record()
        prune_directory(self.directory, mark_completed=True, now=100)
        result = prune_directory(self.directory, now=101)
        self.assertEqual(result["status"], "retired")
        self.assertEqual(result["removed_records"], 0)

    def test_existing_marker_retry_requires_file_and_directory_sync(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            real_fsync = os.fsync
            with patch("prune_phase_journals.os.fsync",
                       side_effect=[None, OSError("directory fsync failed")]):
                with self.assertRaisesRegex(OSError, "directory fsync failed"):
                    publish_marker(fd, ".retired", RETIRED)
            self.assertEqual((self.directory / ".retired").read_bytes(), RETIRED)
            with patch("prune_phase_journals.os.fsync", side_effect=real_fsync) as sync:
                publish_marker(fd, ".retired", RETIRED)
                self.assertEqual(sync.call_count, 2)
                self.assertEqual(sync.call_args.args, (fd,))
        finally:
            os.close(fd)

    def test_retry_does_not_prune_when_existing_tombstone_sync_fails(self):
        record = self.record()
        prune_directory(self.directory, mark_completed=True, now=99)
        (self.directory / ".retired").write_bytes(RETIRED)
        (self.directory / ".retired").chmod(0o600)
        with patch("prune_phase_journals.os.fsync", side_effect=OSError("fsync failed")):
            with self.assertRaisesRegex(OSError, "fsync failed"):
                prune_directory(self.directory, now=100)
        self.assertTrue(record.exists())
        self.assertEqual(prune_directory(self.directory, now=100)["status"], "retired")


if __name__ == "__main__":
    unittest.main()
