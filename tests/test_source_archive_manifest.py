import hashlib
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from source_archive_manifest import parse_manifest, snapshot, verify, write_manifest


def manifest_for(files):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  ./{name}\n"
                   for name, data in sorted(files.items())).encode()


class SourceArchiveManifestTests(unittest.TestCase):
    def archive(self, directory, members):
        path = Path(directory) / "source.tar.gz"
        with tarfile.open(path, "w:gz") as bundle:
            for name, data in members:
                header = tarfile.TarInfo(name)
                header.size = len(data)
                bundle.addfile(header, io.BytesIO(data))
        return path

    def test_exact_archived_bytes_and_paths_with_spaces(self):
        files = {"src/a file.c": b"test source\n"}
        with tempfile.TemporaryDirectory() as directory:
            archive = self.archive(directory, [
                ("artifact/src/a file.c", files["src/a file.c"]),
                ("artifact/SOURCE_SHA256SUMS.txt", manifest_for(files)),
            ])
            digests, contents = snapshot(archive, "artifact")
            verify(digests, contents)
            self.assertEqual(set(digests), set(files))

    def test_changed_payload_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "changed"):
            verify({"a": hashlib.sha256(b"changed").hexdigest()},
                   manifest_for({"a": b"original"}))

    def test_unlisted_or_absent_file_is_rejected(self):
        digest = hashlib.sha256(b"data").hexdigest()
        for digests in ({"a": digest, "new": digest}, {"different": digest}):
            with self.subTest(digests=digests):
                with self.assertRaisesRegex(ValueError, "source manifest mismatch"):
                    verify(digests, manifest_for({"a": b"data"}))

    def test_missing_manifest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing source manifest"):
            verify({"a": "1" * 64}, None)

    def test_manifest_rejects_self_reference_duplicates_and_unsafe_paths(self):
        for contents in (manifest_for({"SOURCE_SHA256SUMS.txt": b"self"}),
                         manifest_for({"a": b"data"}) * 2,
                         manifest_for({"../a": b"escape"}),
                         b"invalid row\n", b""):
            with self.subTest(contents=contents):
                with self.assertRaises(ValueError):
                    parse_manifest(contents)

    def test_archive_rejects_escape_and_duplicate_entries(self):
        for names in (("artifact/../escape",), ("other/a",),
                      ("artifact/a", "artifact/a")):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as directory:
                archive = self.archive(directory, [(name, b"data") for name in names])
                with self.assertRaises(ValueError):
                    snapshot(archive, "artifact")

    def test_archive_rejects_symlink_and_hardlink(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "source.tar.gz"
                with tarfile.open(path, "w:gz") as bundle:
                    header = tarfile.TarInfo("artifact/link")
                    header.type = kind
                    header.linkname = "/etc/passwd"
                    bundle.addfile(header)
                with self.assertRaisesRegex(ValueError, "non-regular"):
                    snapshot(path, "artifact")

    def test_manifest_update_is_portable_sorted_and_atomic(self):
        digests = {"z/file.c": "1" * 64, "a file.c": "2" * 64}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "SOURCE_SHA256SUMS.txt"
            write_manifest(path, digests)
            self.assertEqual(parse_manifest(path.read_bytes()), digests)
            self.assertTrue(path.read_text().splitlines()[0].endswith("  ./a file.c"))
            self.assertEqual(list(Path(directory).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
