import shutil
import subprocess
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path

from knoxbench.ssh_fingerprint import FIXTURE, ed25519_fingerprint, run_ssh_fingerprint_demo


EXPECTED = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ssh-fingerprint", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


@requires_crypto
class HostFingerprintTests(unittest.TestCase):
    def test_known_openssh_fingerprint(self):
        result = run_ssh_fingerprint_demo()
        self.assertEqual(result.blob_size, 51)
        self.assertEqual(result.fingerprint, EXPECTED)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH utility unavailable")
    def test_matches_ssh_keygen(self):
        run = subprocess.run(
            ["ssh-keygen", "-lf", FIXTURE], capture_output=True, text=True, check=True
        )
        self.assertEqual(run.stdout.split()[1], run_ssh_fingerprint_demo().fingerprint)

    def test_comment_and_spacing_do_not_change_fingerprint(self):
        kind, payload, _ = FIXTURE.read_bytes().split()
        for suffix in (b"", b"  different comment\r\n"):
            line = kind + b"\t" + payload + suffix
            self.assertEqual(ed25519_fingerprint(line).fingerprint, EXPECTED)

    def test_unsupported_type(self):
        line = FIXTURE.read_bytes().replace(b"ssh-ed25519", b"ssh-rsa", 1)
        with self.assertRaisesRegex(ValueError, "only ssh-ed25519"):
            ed25519_fingerprint(line)

    def test_malformed_or_multiple_keys(self):
        fixture = FIXTURE.read_bytes()
        payload = fixture.split()[1]
        for data in (
            b"", b"ssh-ed25519", b"ssh-ed25519 !!!",
            b"ssh-ed25519 " + payload[:-4], fixture + fixture,
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                ed25519_fingerprint(data)


class HostFingerprintCliTests(unittest.TestCase):
    @requires_crypto
    def test_cli_shows_fingerprint_and_trust_guidance(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertIn("ssh-ed25519", run.stdout)
        self.assertIn("Fingerprint: " + EXPECTED + "\n", run.stdout)
        self.assertIn("trusted reference", run.stdout)

    def test_rejects_external_input(self):
        for arg in ("other.pub", "host.invalid"):
            with self.subTest(arg=arg):
                run = run_cli(arg, stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("error:", run.stderr)

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra ssh-fingerprint", run.stderr)
        self.assertNotIn("Traceback", run.stderr)
