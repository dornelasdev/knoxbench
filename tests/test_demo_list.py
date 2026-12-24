import re
import subprocess
import sys
import unittest
from pathlib import Path


def run_demo(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "demo", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class DemoListTests(unittest.TestCase):
    def test_registered_commands_once_with_their_extras(self):
        help_run = run_demo("--help")
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        choices = re.search(r"\{([^}]+)\}", help_run.stdout)
        self.assertIsNotNone(choices)
        names = set(choices.group(1).split(","))
        self.assertIn("list", names)

        run = run_demo("list")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        commands = [line.strip() for line in run.stdout.splitlines() if line.startswith("  ")]
        expected = []
        for name in names - {"list"}:
            extra = "" if name in ("hmac-sha256", "pbkdf2", "sha256-padding") else f" --extra {name}"
            expected.append(f"uv run --offline{extra} python -m knoxbench demo {name}")
        self.assertCountEqual(commands, expected)

    def test_grouped_by_purpose_without_running_the_demos(self):
        output = run_demo("list").stdout
        self.assertIn("Encryption\n  uv run --offline --extra rsa ", output)
        self.assertIn("Key derivation and agreement\n  uv run --offline python -m knoxbench demo pbkdf2", output)
        self.assertIn("SSH identity and session concepts", output)
        self.assertNotIn("Fingerprint:", output)

    def test_rejects_extra_arguments(self):
        self.assertEqual(run_demo("list", "other").returncode, 2)
