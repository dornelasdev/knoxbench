import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_x509_demo
from knoxbench.x509_demo import _certificates, run_x509_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "x509", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class X509Tests(unittest.TestCase):
    @requires_crypto
    def test_inclusive_utc_boundaries(self):
        result = run_x509_demo()
        self.assertTrue(result.signature_verified)
        second = timedelta(seconds=1)
        self.assertEqual(result.validity_at(result.not_before - second), "not yet valid")
        self.assertEqual(result.validity_at(result.not_before), "within validity")
        self.assertEqual(result.validity_at(result.not_after), "within validity")
        self.assertEqual(result.validity_at(result.not_after + second), "expired")

    @requires_crypto
    def test_same_issuer_name_but_different_key_fails(self):
        _, leaf = _certificates()
        other_issuer, _ = _certificates()
        self.assertEqual(other_issuer.subject, leaf.issuer)
        output = io.StringIO()
        with patch("knoxbench.x509_demo._certificates", return_value=(other_issuer, leaf)):
            with redirect_stdout(output):
                self.assertEqual(show_x509_demo(), 1)
        self.assertIn("Verified: no", output.getvalue())

    @requires_crypto
    def test_cli_inspects_signature_and_dates_separately(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Subject: CN=Knoxbench Sample\n"
            "Issuer: CN=Knoxbench Test CA\n"
            "Subject key: Ed25519 (32 bytes)\n"
            "Issuer signature: Ed25519 (64 bytes)  Verified: yes\n"
            "Validity (UTC): 2030-01-01 through 2030-12-31\n"
            "2030-06-01: within validity\n"
            "2031-01-01: expired\n"
            "Chain trust not evaluated.\n",
        )

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra x509", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_no_external_input(self):
        self.assertEqual(run_cli("--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_cli("other.pem", stdlib_only=True).returncode, 2)
