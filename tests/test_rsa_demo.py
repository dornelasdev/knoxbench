import subprocess
import sys
import unittest
from unittest.mock import patch
from importlib.util import find_spec
from pathlib import Path

from knoxbench.rsa_demo import run_rsa_demo, run_rsa_pss_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_demo(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


class RsaDemoTests(unittest.TestCase):
    @requires_crypto
    def test_round_trip_at_190_bytes(self):
        result = run_rsa_demo(b"x" * 190)
        self.assertTrue(result.differ)
        self.assertEqual(result.sizes, (256, 256))
        self.assertTrue(result.recovered)

    @requires_crypto
    def test_library_rejects_191_bytes(self):
        with self.assertRaises(ValueError):
            run_rsa_demo(b"x" * 191)

    @requires_crypto
    def test_cli_prints_only_summary(self):
        run = run_demo("rsa")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Ciphertexts differ: yes\n"
            "Ciphertext sizes: 256 bytes, 256 bytes\n"
            "Both recover the source: yes\n",
        )

    def test_missing_dependency(self):
        run = run_demo("rsa", stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("cryptography", run.stderr)
        self.assertIn("uv run --extra rsa python -m knoxbench demo rsa", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_without_dependency(self):
        run = run_demo("rsa", "--help", stdlib_only=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("demo rsa", run.stdout)
        self.assertIn("cryptography", run.stdout)

    def test_demo_rejects_missing_subcommand_and_extra_input(self):
        for args in [(), ("rsa", "message")]:
            with self.subTest(args=args):
                run = run_demo(*args)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("error:", run.stderr)
                self.assertNotIn("Traceback", run.stderr)


class RsaPssTests(unittest.TestCase):
    @requires_crypto
    def test_signature_and_changed_message(self):
        result = run_rsa_pss_demo()
        self.assertEqual(result.signature_size, 256)
        self.assertTrue(result.original_verified)
        self.assertTrue(result.altered_rejected)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_same_signature_and_unexpected_acceptance(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        with patch("cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key") as generate:
            signer = generate.return_value
            signer.sign.return_value = bytes(256)
            result = run_rsa_pss_demo()
        generate.assert_called_once_with(public_exponent=65537, key_size=2048)
        signer.sign.assert_called_once()
        message, scheme, digest = signer.sign.call_args.args
        self.assertIsInstance(scheme, padding.PSS)
        self.assertIsInstance(digest, hashes.SHA256)
        original, altered = signer.public_key.return_value.verify.call_args_list
        self.assertEqual(original.args, (signer.sign.return_value, message, scheme, digest))
        self.assertEqual(altered.args, (signer.sign.return_value, message + b"!", scheme, digest))
        self.assertFalse(result.altered_rejected)
        self.assertFalse(result.passed)

    @requires_crypto
    def test_cli_prints_only_summary(self):
        run = run_demo("rsa-pss")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "RSA-PSS signature: 256 bytes\n"
            "Original message verified: yes\n"
            "Altered message rejected: yes\n",
        )

    def test_missing_dependency(self):
        run = run_demo("rsa-pss", stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra rsa-pss", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_fixed_inputs(self):
        self.assertEqual(run_demo("rsa-pss", "--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_demo("rsa-pss", "message", stdlib_only=True).returncode, 2)
