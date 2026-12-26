import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class CompletePackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "artifact"
        self.archive = Path(temporary.name) / "complete.tar.gz"
        script = self.root / "scripts/package_complete_artifact.sh"
        script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts" / script.name, script)
        (self.root / "SOURCE_SHA256SUMS.txt").write_text(
            hashlib.sha256(script.read_bytes()).hexdigest()
            + "  scripts/package_complete_artifact.sh\n", encoding="ascii")
        for directory in ("cloud-evidence", "paper-assets"):
            evidence = self.root / "results" / directory
            evidence.mkdir(parents=True)
            data = b'{"test_fixture":true}\n'
            (evidence / "raw.json").write_bytes(data)
            capture = b"pcap fixture"
            (evidence / "raw.pcap").write_bytes(capture)
            (evidence / "SHA256SUMS.txt").write_text(
                hashlib.sha256(data).hexdigest() + "  raw.json\n"
                + hashlib.sha256(capture).hexdigest() + "  raw.pcap\n",
                encoding="ascii")

    def package(self):
        return subprocess.run(
            ["bash", "scripts/package_complete_artifact.sh", str(self.archive)],
            cwd=self.root, env={**os.environ, "SOURCE_DATE_EPOCH": "0"},
            capture_output=True, text=True)

    def test_runtime_state_is_excluded_but_raw_evidence_is_retained(self):
        runtime_files = (
            "results/cloud/logs/campaign.log",
            "results/cloud/logs/campaign.pid",
            "results/phase-journal/nonce.phase",
            "results/phase-journal/secret",
            "results/completion-journal/receipt.done",
            "results/cloud/server/replay-journal/server.secret",
            "results/cloud/server/replay-journal/example.journal",
            "results/cloud/server/replay-journal/server.secret.pending",
            "results/custom/replay-journal/untyped-state",
            "runtime/phase-journal/untyped-state",
            "runtime/completion-journal/untyped-state",
            "results/other-worker/nonce.phase",
            "results/other-worker/nonce.phase.pending",
            "custom/server.secret",
            "custom/server.secret.pending",
            "custom/replay.journal",
            "custom/replay.journal.pending",
            "custom/replay.journal.tmp.1234",
            "custom/terminal.done",
            "custom/terminal.done.pending",
            "custom/terminal.done.tmp.1234.1",
        )
        for name in runtime_files:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"runtime fixture, not a real secret\n")
        result = self.package()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.archive) as bundle:
            names = set(bundle.getnames())
            for name in runtime_files:
                self.assertNotIn(f"artifact/{name}", names)
            for directory in ("cloud-evidence", "paper-assets"):
                for name in ("raw.json", "raw.pcap", "SHA256SUMS.txt"):
                    self.assertIn(f"artifact/results/{directory}/{name}", names)

    def test_excluded_build_log_does_not_block_packaging(self):
        path = self.root / ".deps/package-test/CMakeOutput.log"
        path.parent.mkdir(parents=True)
        path.write_text("excluded build log\n", encoding="ascii")
        result = self.package()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.archive.is_file())

    def test_included_runtime_log_is_rejected(self):
        (self.root / "forbidden.log").write_text("must not be released\n")
        result = self.package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("forbidden runtime or credential files", result.stderr)
        self.assertFalse(self.archive.exists())

    def test_unexpected_credentials_are_rejected(self):
        (self.root / "private.key").write_text("dummy credential\n")
        result = self.package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-fixture key material", result.stderr)
        self.assertFalse(self.archive.exists())

    def test_stale_evidence_manifest_is_rejected(self):
        (self.root / "results/paper-assets/raw.json").write_bytes(b"changed\n")
        result = self.package()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.archive.exists())

    def test_missing_evidence_is_rejected_by_complete_packager(self):
        (self.root / "results/cloud-evidence/SHA256SUMS.txt").unlink()
        result = self.package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing checksum manifest", result.stderr)
        self.assertFalse(self.archive.exists())


if __name__ == "__main__":
    unittest.main()
