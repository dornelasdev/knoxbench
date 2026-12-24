import subprocess
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.aes_gcm_demo import run_aead_layout_demo, run_aes_gcm_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False, demo="aes-gcm"):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", demo, *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


class AesGcmDemoTests(unittest.TestCase):
    @requires_crypto
    def test_round_trip_and_independent_rejections(self):
        result = run_aes_gcm_demo()
        self.assertEqual((result.nonce_size, result.tag_size), (12, 16))
        self.assertTrue(result.recovered)
        self.assertTrue(result.ciphertext_rejected)
        self.assertTrue(result.tag_rejected)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_returned_plaintext_cannot_count_as_rejection(self):
        from cryptography.exceptions import InvalidTag

        # Simulate one failed authentication check returning bytes instead of raising.
        source = b"Knoxbench demo"
        with patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM") as aes:
            cipher = aes.return_value
            cipher.encrypt.return_value = bytes(len(source) + 16)
            cipher.decrypt.side_effect = [source, source, InvalidTag()]
            result = run_aes_gcm_demo()
        self.assertTrue(result.recovered)
        self.assertFalse(result.ciphertext_rejected)
        self.assertTrue(result.tag_rejected)
        self.assertFalse(result.passed)

        original, changed_body, changed_tag = [
            call.args[1] for call in cipher.decrypt.call_args_list
        ]
        self.assertNotEqual(changed_body[:-16], original[:-16])
        self.assertEqual(changed_body[-16:], original[-16:])
        self.assertEqual(changed_tag[:-16], original[:-16])
        self.assertNotEqual(changed_tag[-16:], original[-16:])

    @requires_crypto
    def test_cli_prints_only_summary(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Nonce: 12 bytes  Tag: 16 bytes\n"
            "Round trip: yes\n"
            "Modified ciphertext rejected: yes\n"
            "Modified tag rejected: yes\n",
        )

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("cryptography", run.stderr)
        self.assertIn("uv run --extra aes-gcm python -m knoxbench demo aes-gcm", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_without_dependency(self):
        run = run_cli("--help", stdlib_only=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("demo aes-gcm", run.stdout)
        self.assertIn("cryptography", run.stdout)

    def test_rejects_external_input(self):
        run = run_cli("message")
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
        self.assertIn("error:", run.stderr)


class AeadLayoutTests(unittest.TestCase):
    @requires_crypto
    def test_only_ciphertext_and_tag_are_returned(self):
        result = run_aead_layout_demo()
        self.assertEqual((result.nonce_size, result.aad_size), (12, 8))
        self.assertEqual(result.plaintext_size, 14)
        self.assertEqual(result.ciphertext_size, result.plaintext_size)
        self.assertEqual(result.tag_size, 16)
        self.assertTrue(result.recovered)
        self.assertTrue(result.aad_rejected)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_only_aad_changes_and_unexpected_acceptance_fails(self):
        source = b"Knoxbench demo"
        with patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM") as aes:
            cipher = aes.return_value
            cipher.encrypt.return_value = bytes(len(source) + 16)
            cipher.decrypt.return_value = source
            result = run_aead_layout_demo()

        aes.generate_key.assert_called_once_with(bit_length=256)
        cipher.encrypt.assert_called_once()
        nonce, message, aad = cipher.encrypt.call_args.args
        self.assertEqual(len(nonce), 12)
        self.assertEqual(message, source)
        self.assertTrue(aad)
        original, changed = cipher.decrypt.call_args_list
        self.assertEqual(original.args, (nonce, cipher.encrypt.return_value, aad))
        self.assertEqual(changed.args[:2], original.args[:2])
        self.assertNotEqual(changed.args[2], aad)
        self.assertTrue(result.recovered)
        self.assertFalse(result.aad_rejected)
        self.assertFalse(result.passed)

    @requires_crypto
    def test_cli_prints_only_layout_and_outcomes(self):
        run = run_cli(demo="aead-layout")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Nonce: 12 bytes (unique per key)\n"
            "AAD: 8 bytes (public, authenticated)\n"
            "Plaintext: 14 bytes\n"
            "AESGCM.encrypt() returns 30 bytes\n"
            "  [0:14] ciphertext (14 bytes)\n"
            "  [14:30] authentication tag (16 bytes)\n"
            "Round trip: yes\n"
            "Changed AAD rejected: yes\n",
        )

    def test_missing_dependency(self):
        run = run_cli(demo="aead-layout", stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra aead-layout", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_fixed_inputs(self):
        help_run = run_cli("--help", demo="aead-layout", stdlib_only=True)
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        for arg in ("--key", "--aad", "--nonce", "message"):
            with self.subTest(arg=arg):
                run = run_cli(arg, demo="aead-layout", stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
