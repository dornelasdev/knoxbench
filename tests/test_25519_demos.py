import subprocess
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.ed25519_demo import run_ed25519_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_demo(name, *args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", name, *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


class Ed25519DemoTests(unittest.TestCase):
    @requires_crypto
    def test_signature_verifies_only_for_original(self):
        result = run_ed25519_demo()
        self.assertTrue(result.original_verified)
        self.assertTrue(result.modified_rejected)

    @requires_crypto
    def test_unexpected_acceptance_fails_the_check(self):
        with patch("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey") as key:
            private = key.generate.return_value
            verify = private.public_key.return_value.verify
            verify.return_value = None
            result = run_ed25519_demo()
        self.assertFalse(result.modified_rejected)
        private.sign.assert_called_once()
        original, modified = verify.call_args_list
        self.assertIs(original.args[0], private.sign.return_value)
        self.assertIs(modified.args[0], original.args[0])
        self.assertNotEqual(modified.args[1], original.args[1])

    @requires_crypto
    def test_cli_prints_only_results(self):
        run = run_demo("ed25519")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Original message verified: yes\nModified message rejected: yes\n",
        )

    def test_missing_dependency(self):
        run = run_demo("ed25519", stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("uv run --extra ed25519 python -m knoxbench demo ed25519", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_rejects_external_message(self):
        run = run_demo("ed25519", "message")
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
