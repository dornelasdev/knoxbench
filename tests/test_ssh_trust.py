import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_ssh_trust_demo
from knoxbench.ssh_fingerprint import FIXTURE
from knoxbench.ssh_trust import CHANGED_FIXTURE, Decision, run_ssh_trust_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "ssh-trust", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
    )


@requires_crypto
class HostTrustTests(unittest.TestCase):
    def test_trusted_host_matches(self):
        match, _, _ = run_ssh_trust_demo()
        self.assertEqual(match.host, "build.invalid")
        self.assertEqual(match.presented, match.trusted)
        self.assertIs(match.decision, Decision.MATCH)

    def test_same_key_on_another_host_stays_unknown(self):
        match, unknown, _ = run_ssh_trust_demo()
        self.assertNotEqual(match.host, unknown.host)
        self.assertEqual(match.presented, unknown.presented)
        self.assertIsNone(unknown.trusted)
        self.assertIs(unknown.decision, Decision.UNKNOWN)
        self.assertEqual(run_ssh_trust_demo()[1], unknown)

    def test_changed_key_never_replaces_the_reference(self):
        match, _, changed = run_ssh_trust_demo()
        self.assertEqual(match.host, changed.host)
        self.assertEqual(changed.trusted, match.trusted)
        self.assertNotEqual(changed.presented, changed.trusted)
        self.assertIs(changed.decision, Decision.CHANGED)
        self.assertEqual(run_ssh_trust_demo()[2], changed)

    def test_trust_is_independent_of_the_presented_fixture(self):
        with patch("knoxbench.ssh_fingerprint.FIXTURE", CHANGED_FIXTURE):
            first, _, _ = run_ssh_trust_demo()
        self.assertIs(first.decision, Decision.CHANGED)

    def test_duplicate_fixtures_fail_the_demo(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("knoxbench.ssh_trust.CHANGED_FIXTURE", FIXTURE):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(show_ssh_trust_demo(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("expected decisions", stderr.getvalue())


class HostTrustCliTests(unittest.TestCase):
    @requires_crypto
    def test_cli_shows_all_decisions(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertIn("MATCH    build.invalid  Continue", run.stdout)
        self.assertIn("UNKNOWN  new.invalid    Pause", run.stdout)
        self.assertIn("independently verified reference", run.stdout)
        self.assertIn("CHANGED  build.invalid  Stop. Do not bypass", run.stdout)
        self.assertIn("Trusted:   (none)", run.stdout)
        self.assertEqual(run.stdout.count("Presented: SHA256:"), 3)

    def test_fixed_inputs_only(self):
        for arg in ("other.invalid", "other.pub", "--accept"):
            with self.subTest(arg=arg):
                run = run_cli(arg, stdlib_only=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("error:", run.stderr)

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra ssh-trust", run.stderr)
        self.assertNotIn("Traceback", run.stderr)
