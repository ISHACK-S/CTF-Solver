import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from ctf_solver.intake import IntakeError, inspect_challenge_archive


def make_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return output.getvalue()


class ChallengeIntakeTests(unittest.TestCase):
    def test_synthetic_archive_recon_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "synthetic.zip"
            archive.write_bytes(make_zip([("readme.txt", b"RSA challenge, ciphertext follows"), ("image.png", b"\x89PNG\r\n\x1a\nDATA")]))
            report = inspect_challenge_archive(archive, root / "out")
            self.assertEqual(2, report["file_count"])
            self.assertIn("Crypto", report["classification"])
            self.assertEqual("PNG image", next(item["type"] for item in report["files"] if item["path"] == "image.png"))
            self.assertEqual(64, len(report["archive_sha256"]))

    def test_zip_slip_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "bad.zip"
            archive.write_bytes(make_zip([("../outside", b"bad")]))
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(archive, root / "out")
            self.assertFalse((root / "outside").exists())

    def test_nested_depth_limit(self):
        nested = make_zip([("deep.txt", b"x")])
        archive_data = make_zip([("inner.zip", nested)])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "nested.zip"
            archive.write_bytes(archive_data)
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(archive, root / "out", {"max_nesting_depth": 0})

    def test_limits_and_malformed_archives(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "many.zip"
            archive.write_bytes(make_zip([("a", b"1234")]))
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(archive, root / "out", {"max_file_bytes": 2})
            malformed = root / "broken.zip"
            malformed.write_bytes(b"not zip")
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(malformed, root / "broken-out")

    def test_entry_limit_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "count.zip"
            archive.write_bytes(make_zip([("a.txt", b"a"), ("b.txt", b"b")]))
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(archive, root / "out", {"max_entries": 1})
            duplicate = root / "duplicate.zip"
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w") as zf:
                zf.writestr("same.txt", "first")
                zf.writestr("SAME.txt", "second")
            duplicate.write_bytes(output.getvalue())
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(duplicate, root / "duplicate-out")

    def test_symlink_entries_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "symlink.zip"
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w") as zf:
                info = zipfile.ZipInfo("link")
                info.create_system = 3
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, "../../outside")
            archive.write_bytes(output.getvalue())
            with self.assertRaises(IntakeError):
                inspect_challenge_archive(archive, root / "out")


if __name__ == "__main__":
    unittest.main()
