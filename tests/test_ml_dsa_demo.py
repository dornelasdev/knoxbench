import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_ml_dsa_demo
from knoxbench.ml_dsa_demo import run_ml_dsa_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ml-dsa", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class MlDsaTests(unittest.TestCase):
    @requires_crypto
    def test_signature_sizes_and_message_checks(self):
        result = run_ml_dsa_demo()
        self.assertEqual((result.public_key_size, result.signature_size), (1952, 3309))
        self.assertTrue(result.original_verified)
        self.assertTrue(result.altered_rejected)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_reuses_signature_and_fails_on_unexpected_acceptance(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa

        with patch.object(mldsa, "MLDSA65PublicKey") as public:
            result = run_ml_dsa_demo()
        original, altered = public.from_public_bytes.return_value.verify.call_args_list
        self.assertIs(original.args[0], altered.args[0])
        self.assertEqual(original.args[1], b"Knoxbench update 1")
        self.assertEqual(altered.args[1], b"Knoxbench update 2")
        self.assertFalse(result.altered_rejected)
        self.assertFalse(result.passed)

    @requires_crypto
    def test_cli_prints_only_sizes_and_outcomes(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "ML-DSA-65 public key: 1952 bytes\n"
            "Signature: 3309 bytes\n"
            "Original message verified: yes\n"
            "Altered message rejected: yes\n",
        )

    @requires_crypto
    def test_unavailable_backend(self):
        from cryptography.exceptions import UnsupportedAlgorithm

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("knoxbench.__main__.run_ml_dsa_demo", side_effect=UnsupportedAlgorithm("unavailable")):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(show_ml_dsa_demo(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("ML-DSA-65 is unavailable", stderr.getvalue())

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra ml-dsa", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_no_external_input(self):
        self.assertEqual(run_cli("--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_cli("input", stdlib_only=True).returncode, 2)
