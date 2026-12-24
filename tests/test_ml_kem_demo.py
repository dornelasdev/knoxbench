import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_ml_kem_demo
from knoxbench.ml_kem_demo import run_ml_kem_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ml-kem", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class MlKemTests(unittest.TestCase):
    @requires_crypto
    def test_encapsulation_sizes_and_agreement(self):
        result = run_ml_kem_demo()
        self.assertEqual(result.public_key_size, 1184)
        self.assertEqual(result.ciphertext_size, 1088)
        self.assertEqual(result.shared_key_size, 32)
        self.assertTrue(result.keys_match)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_cli_prints_only_sizes_and_agreement(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "ML-KEM-768 public key: 1184 bytes\n"
            "Encapsulation ciphertext: 1088 bytes\n"
            "Shared key: 32 bytes\n"
            "Shared keys match: yes\n",
        )

    @requires_crypto
    def test_unavailable_backend(self):
        from cryptography.exceptions import UnsupportedAlgorithm

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("knoxbench.__main__.run_ml_kem_demo", side_effect=UnsupportedAlgorithm("unavailable")):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(show_ml_kem_demo(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("ML-KEM-768 is unavailable", stderr.getvalue())

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra ml-kem", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_no_external_input(self):
        self.assertEqual(run_cli("--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_cli("input", stdlib_only=True).returncode, 2)
