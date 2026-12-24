import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from knoxbench.sha256_padding import run_sha256_padding_demo


ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "demo", "sha256-padding", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class PaddingTests(unittest.TestCase):
    def test_padding_counts_and_big_endian_bit_lengths(self):
        rows, digest = run_sha256_padding_demo()
        self.assertEqual(digest, ABC)
        self.assertEqual(len(rows), 3)
        expected = [(3, 24, 52, 1), (55, 440, 0, 1), (56, 448, 63, 2)]
        for row, (size, bits, zeros, blocks) in zip(rows, expected):
            self.assertEqual((row.byte_count, row.bit_count), (size, bits))
            self.assertEqual((row.zero_bytes, row.blocks), (zeros, blocks))
            self.assertEqual(row.length_field, bits.to_bytes(8, "big"))
            self.assertEqual(size + 1 + zeros + len(row.length_field), 64 * blocks)

    def test_library_gets_only_the_original_input(self):
        with patch("knoxbench.sha256_padding.hashlib.sha256") as sha256:
            run_sha256_padding_demo()
        sha256.assert_called_once_with(b"abc")

    def test_stdlib_cli_shows_reference_and_boundary(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertIn("reference padding", run.stdout)
        self.assertIn("No hashlib internals traced", run.stdout)
        self.assertIn('hashlib SHA-256("abc"): ' + ABC, run.stdout)
        lines = [" ".join(line.split()) for line in run.stdout.splitlines()]
        self.assertIn("abc 3 24 0x80 52 0000000000000018 1", lines)
        self.assertIn("a x 55 55 440 0x80 0 00000000000001b8 1", lines)
        self.assertIn("a x 56 56 448 0x80 63 00000000000001c0 2", lines)

    def test_fixed_inputs_only(self):
        self.assertEqual(run_cli("--help").returncode, 0)
        self.assertEqual(run_cli("abc").returncode, 2)
