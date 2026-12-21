import io
import subprocess
import sys
import unittest
from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_ssh_public_key_demo
from knoxbench.ssh_fingerprint import FIXTURE, run_ssh_fingerprint_demo
from knoxbench.ssh_public_key import run_ssh_public_key_demo
from knoxbench.ssh_trust import CHANGED_FIXTURE


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)
PUBLIC_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
FINGERPRINT = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ssh-public-key", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


@requires_crypto
class PublicKeyTests(unittest.TestCase):
    def test_rfc8032_test_one(self):
        result = run_ssh_public_key_demo()
        self.assertEqual(result.raw.hex(), PUBLIC_HEX)
        self.assertEqual(result.fingerprint, FINGERPRINT)

    def test_serialized_fields_and_host_fixture(self):
        result = run_ssh_public_key_demo()
        blob = result.blob
        self.assertEqual(len(blob), 51)
        self.assertEqual(int.from_bytes(blob[:4], "big"), 11)
        self.assertEqual(blob[4:15], b"ssh-ed25519")
        self.assertEqual(int.from_bytes(blob[15:19], "big"), 32)
        self.assertEqual(blob[19:], result.raw)
        self.assertEqual(blob, b64decode(FIXTURE.read_bytes().split()[1], validate=True))
        self.assertEqual(result.fingerprint, run_ssh_fingerprint_demo().fingerprint)

    def test_incorrect_public_answer_stops_demo(self):
        with patch("knoxbench.fixtures.rfc8032_test1.PUBLIC_KEY", bytes(32)):
            with self.assertRaisesRegex(ValueError, "RFC 8032"):
                run_ssh_public_key_demo()

    def test_different_host_key_stops_before_output(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("knoxbench.ssh_public_key.FIXTURE", CHANGED_FIXTURE):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(show_ssh_public_key_demo(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("differs from the SSH host fixture", stderr.getvalue())


class PublicKeyCliTests(unittest.TestCase):
    @requires_crypto
    def test_only_public_output_and_same_fingerprint_as_existing_cli(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(run.stdout.splitlines(), [
            "RFC 8032 test 1 (test only): 32-byte seed -> Ed25519 via cryptography",
            f"Raw public key (32 bytes): {PUBLIC_HEX}",
            "OpenSSH blob (51 bytes, lengths in hex):",
            "  0000000b | ssh-ed25519 | 00000020 | raw public key [19:51]",
            "Checks: RFC public key and bundled SSH host key match",
            f"Fingerprint: {FINGERPRINT}",
        ])
        previous = subprocess.run(
            [sys.executable, "-m", "knoxbench", "demo", "ssh-fingerprint"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, check=True,
        )
        self.assertIn(run.stdout.splitlines()[-1], previous.stdout.splitlines())

    def test_rejects_external_inputs(self):
        for arg in ("other.pub", "--seed", "--key"):
            with self.subTest(arg=arg):
                run = run_cli(arg, stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("error:", run.stderr)

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra ssh-public-key", run.stderr)
        self.assertNotIn("Traceback", run.stderr)
