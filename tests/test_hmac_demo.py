import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from knoxbench.hmac_demo import run_hmac_demo


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "demo", "hmac-sha256", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class HmacTests(unittest.TestCase):
    def test_only_original_message_and_key_verify(self):
        result = run_hmac_demo()
        self.assertEqual((result.digest_size, result.tag_size), (32, 32))
        self.assertTrue(result.original_verified)
        self.assertTrue(result.altered_rejected)
        self.assertTrue(result.wrong_key_rejected)
        self.assertTrue(result.passed)

    def test_reusing_the_original_key_fails_the_different_key_check(self):
        with patch("knoxbench.hmac_demo.secrets.token_bytes", return_value=bytes(32)):
            result = run_hmac_demo()
        self.assertTrue(result.original_verified and result.altered_rejected)
        self.assertFalse(result.wrong_key_rejected)
        self.assertFalse(result.passed)

    def test_unexpected_acceptance_fails_the_demo(self):
        with patch("knoxbench.hmac_demo.hmac.compare_digest", return_value=True):
            result = run_hmac_demo()
        self.assertFalse(result.altered_rejected)
        self.assertFalse(result.passed)

    def test_stdlib_cli_shows_no_key_or_tag_bytes(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "SHA-256 digest: 32 bytes (no key)\n"
            "HMAC-SHA256 tag: 32 bytes (shared key)\n"
            "Original message verified: yes\n"
            "Altered message rejected: yes\n"
            "Different key rejected: yes\n",
        )

    def test_fixed_inputs_only(self):
        for arg in ("--key", "message"):
            with self.subTest(arg=arg):
                run = run_cli(arg)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
