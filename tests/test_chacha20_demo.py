import subprocess
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.chacha20_demo import run_chacha20_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "chacha20-poly1305", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class ChaCha20Tests(unittest.TestCase):
    @requires_crypto
    def test_round_trip_and_three_rejections(self):
        result = run_chacha20_demo()
        self.assertEqual((result.nonce_size, result.tag_size), (12, 16))
        self.assertTrue(result.recovered)
        self.assertTrue(result.header_rejected)
        self.assertTrue(result.ciphertext_rejected)
        self.assertTrue(result.tag_rejected)
        self.assertTrue(result.passed)

    @requires_crypto
    def test_only_one_input_changes_and_returned_bytes_fail_the_check(self):
        from cryptography.exceptions import InvalidTag

        source = b"Knoxbench demo"
        with patch("cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305") as aead:
            cipher = aead.return_value
            cipher.encrypt.return_value = bytes(len(source) + 16)
            cipher.decrypt.side_effect = [source, source, InvalidTag(), InvalidTag()]
            result = run_chacha20_demo()

        aead.generate_key.assert_called_once_with()
        cipher.encrypt.assert_called_once()
        nonce, message, header = cipher.encrypt.call_args.args
        self.assertEqual(len(nonce), 12)
        self.assertEqual(message, source)
        self.assertTrue(header)
        original, changed_header, body, tag = [c.args for c in cipher.decrypt.call_args_list]
        self.assertEqual(original, (nonce, cipher.encrypt.return_value, header))
        self.assertEqual(changed_header[:2], original[:2])
        self.assertNotEqual(changed_header[2], header)
        self.assertEqual(body[::2], (nonce, header))
        self.assertEqual(tag[::2], (nonce, header))
        self.assertNotEqual(body[1][:-16], original[1][:-16])
        self.assertEqual(body[1][-16:], original[1][-16:])
        self.assertEqual(tag[1][:-16], original[1][:-16])
        self.assertNotEqual(tag[1][-16:], original[1][-16:])
        self.assertFalse(result.header_rejected)
        self.assertFalse(result.passed)

    @requires_crypto
    def test_cli_prints_only_summary(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Nonce: 12 bytes  Tag: 16 bytes\n"
            "Round trip: yes\n"
            "Modified public header rejected: yes\n"
            "Modified ciphertext rejected: yes\n"
            "Modified tag rejected: yes\n",
        )

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra chacha20-poly1305", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_fixed_inputs(self):
        help_run = run_cli("--help", stdlib_only=True)
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        self.assertIn("cryptography", help_run.stdout)
        for arg in ("--key", "--nonce", "message"):
            with self.subTest(arg=arg):
                run = run_cli(arg, stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
