import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SourcePackageTests(unittest.TestCase):
    def test_repeatable_archive_with_explicit_epoch(self):
        with tempfile.TemporaryDirectory() as temporary:
            archives = [Path(temporary) / f"source-{index}.tar.gz" for index in range(2)]
            environment = {**os.environ, "SOURCE_DATE_EPOCH": "1234567890"}
            for archive in archives:
                subprocess.run(
                    ["bash", "scripts/package_source_release.sh", str(archive)],
                    cwd=ROOT, env=environment, check=True,
                    capture_output=True, text=True)
            self.assertEqual(archives[0].read_bytes(), archives[1].read_bytes())
            with tarfile.open(archives[0], "r:gz") as bundle:
                self.assertTrue(all(member.mtime == 1234567890 for member in bundle))

    def test_invalid_epoch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "source.tar.gz"
            result = subprocess.run(
                ["bash", "scripts/package_source_release.sh", str(archive)],
                cwd=ROOT, env={**os.environ, "SOURCE_DATE_EPOCH": "yesterday"},
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SOURCE_DATE_EPOCH", result.stderr)
            self.assertFalse(archive.exists())

    def test_archive_inside_source_is_refused(self):
        result = subprocess.run(
            ["bash", "scripts/package_source_release.sh", str(ROOT / "nested-source.tar.gz")],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the repository", result.stderr)

    def test_manifest_updater_matches_packaged_file_set(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest = Path(temporary) / "SOURCE_SHA256SUMS.txt"
            subprocess.run(
                ["bash", "scripts/update_source_manifest.sh", str(manifest)],
                cwd=ROOT, check=True, capture_output=True, text=True,
                env={**os.environ, "SOURCE_DATE_EPOCH": "0"},
            )
            self.assertGreater(len(manifest.read_text(encoding="ascii").splitlines()), 0)
            checked = subprocess.run(
                ["sha256sum", "-c", str(manifest)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertFalse(any(line.endswith("  ./SOURCE_SHA256SUMS.txt")
                                 for line in manifest.read_text().splitlines()))

    def test_stale_manifest_fails_closed_before_archive_is_published(self):
        target = ROOT / "README.md"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\nmanifest regression fixture\n")
            with tempfile.TemporaryDirectory() as temporary:
                archive = Path(temporary) / "stale-source.tar.gz"
                result = subprocess.run(
                    ["bash", "scripts/package_source_release.sh", str(archive)],
                    cwd=ROOT, capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("source manifest mismatch", result.stderr)
                self.assertFalse(archive.exists())
        finally:
            target.write_bytes(original)

    def test_unlisted_source_is_rejected(self):
        target = ROOT / "tests" / "unlisted-package-fixture.txt"
        self.assertFalse(target.exists())
        try:
            target.write_text("unlisted source fixture\n", encoding="ascii")
            with tempfile.TemporaryDirectory() as temporary:
                archive = Path(temporary) / "unlisted-source.tar.gz"
                result = subprocess.run(
                    ["bash", "scripts/package_source_release.sh", str(archive)],
                    cwd=ROOT, capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unlisted-package-fixture.txt", result.stderr)
                self.assertFalse(archive.exists())
        finally:
            target.unlink(missing_ok=True)

    def test_alternate_manifest_inside_tree_is_rejected(self):
        target = ROOT / "alternate-source-manifest.txt"
        self.assertFalse(target.exists())
        result = subprocess.run(
            ["bash", "scripts/update_source_manifest.sh", str(target)],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside the repository", result.stderr)
        self.assertFalse(target.exists())

    def test_source_archive_excludes_runtime_and_binary_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "oasis-source.tar.gz"
            subprocess.run(
                ["bash", "scripts/package_source_release.sh", str(archive)],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue(archive.is_file())
            self.assertTrue(Path(f"{archive}.sha256").is_file())

            with tarfile.open(archive, "r:gz") as bundle:
                names = bundle.getnames()

            manifest_name = f"{ROOT.name}/SOURCE_SHA256SUMS.txt"
            self.assertIn(manifest_name, names)

            forbidden_suffixes = (
                ".a", ".o", ".so", ".pem", ".crt", ".pcap",
                ".pcapng", ".log", ".pid", ".pyc",
            )
            forbidden_parts = {
                ".deps", ".git", ".local-deps", ".vscode", "auth",
                "bin", "results", "tls", "__pycache__", "node_modules",
            }
            for name in names:
                path = Path(name)
                self.assertFalse(name.endswith(forbidden_suffixes), name)
                self.assertTrue(forbidden_parts.isdisjoint(path.parts), name)
                self.assertFalse(name.endswith("/vtd/vtd"), name)

            required = {
                "scripts/run_retained_arc_coordinator.py",
                "scripts/validate_lifecycle_evidence.py",
                "docs/FULL_CYCLE_COMPLETION_GATES.md",
                "vendor/paraswap/two-party computation/src/preswap_client.c",
                "vendor/paraswap/two-party computation/src/preswap_server.c",
                "vendor/paraswap/two-party computation/src/host_ledger.c",
                "vendor/paraswap/two-party computation/src/host_recovery.c",
                "scripts/run_local_smoke.sh",
                "scripts/run_reduced_wan_role.sh",
                "scripts/build_cloud_cost_report.py",
                "vendor/paraswap/two-party computation/src/completion_journal.c",
                "vendor/paraswap/two-party computation/src/completion_journal_test.c",
            }
            relative_names = {
                "/".join(Path(name).parts[1:]) for name in names
            }
            self.assertTrue(required.issubset(relative_names))

            with tempfile.TemporaryDirectory() as extracted:
                with tarfile.open(archive, "r:gz") as bundle:
                    bundle.extractall(extracted)
                packaged_root = Path(extracted) / ROOT.name
                manifest_lines = (
                    (packaged_root / "SOURCE_SHA256SUMS.txt")
                    .read_text(encoding="ascii")
                    .splitlines()
                )
                self.assertFalse(
                    any(line.endswith("  ./SOURCE_SHA256SUMS.txt") for line in manifest_lines)
                )
                subprocess.run(
                    ["sha256sum", "-c", "SOURCE_SHA256SUMS.txt"],
                    cwd=packaged_root,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                # Package tests must run with no retained cloud/paper evidence.
                self.assertFalse((packaged_root / "results").exists())
                subprocess.run(
                    ["python3", "-m", "unittest", "discover", "-s", "tests",
                     "-p", "test_complete_package.py", "-q"],
                    cwd=packaged_root, check=True, capture_output=True, text=True,
                )


if __name__ == "__main__":
    unittest.main()
