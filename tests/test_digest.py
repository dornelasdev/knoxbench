import hashlib
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from knoxbench.digest import sha256_file


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path("tests/fixtures/abc.txt")
EXPECTED = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def run_digest(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "digest", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


class FileDigestTests(unittest.TestCase):
    def test_fixture_without_site_packages(self):
        run = run_digest(FIXTURE)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, EXPECTED + "\n")

    def test_empty_and_multichunk_binary_files(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "binary input"
            for data in (b"", bytes(range(256)) * 513 + b"\x00"):
                with self.subTest(length=len(data)):
                    path.write_bytes(data)
                    self.assertEqual(sha256_file(path), hashlib.sha256(data).hexdigest())

    def test_case_insensitive_match(self):
        run = run_digest(FIXTURE, "--verify", EXPECTED.upper())
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, "SHA-256 match\n")

    def test_mismatch(self):
        run = run_digest(FIXTURE, "--verify", "0" * 64)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "SHA-256 mismatch\n")

    def test_invalid_hex(self):
        for value in ("", "a" * 63, "a" * 65, "z" * 64, EXPECTED + "\n"):
            with self.subTest(length=len(value)):
                run = run_digest(FIXTURE, "--verify", value)
                self.assertEqual(run.returncode, 2)
                self.assertIn("64 hexadecimal digits", run.stderr)
                self.assertEqual(run.stdout, "")

    def test_path_required_and_must_be_a_file(self):
        with TemporaryDirectory() as directory:
            for args in [(), (directory,), (Path(directory) / "missing",)]:
                with self.subTest(args=args):
                    run = run_digest(*args)
                    self.assertEqual(run.returncode, 2)
                    self.assertIn("error:", run.stderr)
                    self.assertNotIn("Traceback", run.stderr)
                    self.assertEqual(run.stdout, "")
