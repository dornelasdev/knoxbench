import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from knoxbench.pbkdf2_demo import run_pbkdf2_demo


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "demo", "pbkdf2", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class Pbkdf2Tests(unittest.TestCase):
    def test_only_the_salt_changes(self):
        with patch("knoxbench.pbkdf2_demo.hashlib.pbkdf2_hmac") as derive:
            derive.return_value = bytes(32)
            result = run_pbkdf2_demo()
        first, repeat, changed = derive.call_args_list
        self.assertEqual(first, repeat)
        self.assertEqual(first.args[:2], ("sha256", b"Knoxbench public example"))
        self.assertEqual(first.args[3], 100_000)
        self.assertEqual(first.kwargs, {"dklen": 32})
        self.assertEqual(changed.args[:2], first.args[:2])
        self.assertEqual(changed.args[3:], first.args[3:])
        self.assertEqual(changed.kwargs, first.kwargs)
        self.assertNotEqual(first.args[2], changed.args[2])
        self.assertFalse(result.changed_salt_differs)
        self.assertFalse(result.passed)

    def test_inconsistent_repeat_fails(self):
        with patch("knoxbench.pbkdf2_demo.hashlib.pbkdf2_hmac") as derive:
            derive.side_effect = [b"a" * 32, b"b" * 32, b"c" * 32]
            result = run_pbkdf2_demo()
        self.assertFalse(result.repeat_matches)
        self.assertFalse(result.passed)

    def test_stdlib_cli_shows_parameters_and_comparisons_only(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "PBKDF2-HMAC-SHA256: 100000 iterations\n"
            "Salt: 16 bytes  Derived key: 32 bytes\n"
            "Same inputs match: yes\n"
            "Changing only the salt changes the key: yes\n",
        )

    def test_fixed_inputs_only(self):
        for arg in ("--password", "--salt", "--iterations", "input"):
            with self.subTest(arg=arg):
                run = run_cli(arg)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
