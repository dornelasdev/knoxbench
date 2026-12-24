import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import Mock, call, patch

from knoxbench.__main__ import show_ssh_client_auth_demo
from knoxbench.ssh_client_auth import KeyCheck, run_ssh_client_auth_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ssh-client-auth", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


@requires_crypto
class ClientAuthTests(unittest.TestCase):
    def test_allowed_key_needs_a_signature_for_the_same_message(self):
        result = run_ssh_client_auth_demo()
        self.assertEqual((result.public_key_size, result.signature_size), (32, 64))
        self.assertEqual(result.key_only, KeyCheck(True, "absent"))
        self.assertEqual(result.original, KeyCheck(True, "verified"))
        self.assertEqual(result.altered, KeyCheck(True, "rejected"))
        self.assertTrue(result.passed)

    def test_other_key_can_verify_its_own_signature_without_being_allowed(self):
        result = run_ssh_client_auth_demo()
        self.assertEqual(result.wrong_key, KeyCheck(False, "rejected"))
        self.assertEqual(result.other_signer, KeyCheck(False, "verified"))

    def test_reuses_original_signature_and_fails_if_everything_verifies(self):
        first, other = Mock(), Mock()
        for signer, marker in ((first, b"a"), (other, b"b")):
            signer.public_key.return_value.public_bytes_raw.return_value = marker * 32
            signer.sign.return_value = marker * 64

        # Both mock verifiers accept everything, including the two invalid cases.
        with patch("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey") as keys:
            keys.generate.side_effect = [first, other]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(show_ssh_client_auth_demo(), 1)

        message = b"Knoxbench illustrative client proof"
        first.sign.assert_called_once_with(message)
        other.sign.assert_called_once_with(message)
        self.assertEqual(
            first.public_key.return_value.verify.call_args_list,
            [call(first.sign.return_value, message), call(first.sign.return_value, message + b"!")],
        )
        self.assertEqual(
            other.public_key.return_value.verify.call_args_list,
            [call(first.sign.return_value, message), call(other.sign.return_value, message)],
        )


class ClientAuthCliTests(unittest.TestCase):
    @requires_crypto
    def test_cli_prints_only_sizes_and_outcomes(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "Offline Ed25519 illustration. No SSH handshake or login.\n"
            "Raw public key: 32 bytes  Signature: 64 bytes\n"
            "Case                 Key allowed   Signature\n"
            "Public key only      yes           absent\n"
            "Original message     yes           verified\n"
            "Altered message      yes           rejected\n"
            "Wrong public key     no            rejected\n"
            "Other key signs      no            verified\n"
            "An allowed public key alone cannot prove possession.\n",
        )

    def test_help_without_dependency(self):
        run = run_cli("--help", stdlib_only=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Offline Ed25519", run.stdout)
        self.assertIn("cryptography", run.stdout)

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("uv run --extra ssh-client-auth python -m knoxbench demo ssh-client-auth", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_rejects_external_inputs(self):
        for arg in ("other.pub", "host.invalid", "--message", "--key"):
            with self.subTest(arg=arg):
                run = run_cli(arg, stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("error:", run.stderr)
