import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_key_formats_demo
from knoxbench.key_formats import run_key_formats_demo
from knoxbench.ssh_trust import CHANGED_FIXTURE


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "key-formats", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class KeyFormatsTests(unittest.TestCase):
    @requires_crypto
    def test_sizes_and_three_public_key_round_trips(self):
        forms = run_key_formats_demo()
        self.assertEqual([form.size for form in forms], [32, 44, 113])
        self.assertTrue(all(form.matches for form in forms))

    @requires_crypto
    def test_different_public_key_fails_reload_check(self):
        from cryptography.hazmat.primitives import serialization

        other = serialization.load_ssh_public_key(CHANGED_FIXTURE.read_bytes())
        out = io.StringIO()
        with patch.object(serialization, "load_der_public_key", return_value=other):
            with redirect_stdout(out):
                self.assertEqual(show_key_formats_demo(), 1)
        self.assertIn("DER (SPKI)      44  no", out.getvalue())

    @requires_crypto
    def test_inconsistent_base64_body_stops_before_success_output(self):
        out, err = io.StringIO(), io.StringIO()
        with patch("knoxbench.key_formats.b64decode", return_value=b"different"):
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(show_key_formats_demo(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("public key formats", err.getvalue())

    @requires_crypto
    def test_cli_prints_sizes_and_results_only(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Ed25519      Bytes  Same key after reload\n"
            "Raw             32  yes\n"
            "DER (SPKI)      44  yes\n"
            "PEM (SPKI)     113  yes\n"
            "PEM Base64 decodes to the DER bytes. Base64 provides no encryption.\n",
        )

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra key-formats", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_fixed_inputs(self):
        self.assertEqual(run_cli("--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_cli("other.pub", stdlib_only=True).returncode, 2)
