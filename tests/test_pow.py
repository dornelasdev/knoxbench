import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from itertools import product
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import main
from knoxbench.pow_trace import trace_pow


class PowTraceTests(unittest.TestCase):
    def test_reference_example(self):
        trace = trace_pow(42, 163, 31243)
        self.assertEqual(trace.result, 9810)
        self.assertEqual(trace.squarings, 7)
        self.assertEqual(trace.multiplications, 3)
        self.assertEqual(trace.reductions, 10)
        self.assertEqual(
            [step.residue for step in trace.steps],
            [1764, 18639, 1763, 15112, 17457, 2627, 27669, 6107, 22550, 9810],
        )

    def test_small_inputs_against_python(self):
        for base, exponent, modulus in product(range(-6, 7), range(17), range(1, 9)):
            with self.subTest(base=base, exponent=exponent, modulus=modulus):
                trace = trace_pow(base, exponent, modulus)
                self.assertEqual(trace.result, pow(base, exponent, modulus))
                tail = bin(exponent)[3:]  # Skip "0b" and the first digit.
                self.assertEqual(trace.squarings, len(tail))
                self.assertEqual(trace.multiplications, tail.count("1"))
                start = base if exponent else 1
                setup = int(not 0 <= start < modulus)
                self.assertEqual(trace.reductions, setup + len(tail) + tail.count("1"))

    def test_zero_exponent_and_modulus_one(self):
        trace = trace_pow(0, 0, 1)
        self.assertEqual(trace.steps, ())
        self.assertEqual(trace.start, 1)
        self.assertEqual(trace.reductions, 1)
        self.assertEqual(trace.result, 0)

    def test_one_bit_needs_only_initial_reduction(self):
        trace = trace_pow(-2, 1, 5)
        self.assertEqual(trace.steps, ())
        self.assertEqual(trace.reductions, 1)
        self.assertEqual(trace.result, 3)


class PowCliTests(unittest.TestCase):
    def run_trace(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "knoxbench", "trace", *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
        )

    def test_example(self):
        run = self.run_trace()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Reference trace", run.stdout)
        self.assertIn("0b10100011", run.stdout)
        self.assertIn("1764 * 1764 = 3111696  ->  3111696 % 31243 = 18639", run.stdout)
        self.assertIn("Squarings: 7\nMultiplications: 3\nReductions: 10", run.stdout)
        self.assertIn("Result: 9810\nCheck: matches Python pow (9810)", run.stdout)

        for args in [("42", "163", "31243"), ("pow", "42", "163", "31243")]:
            explicit = self.run_trace(*args)
            self.assertEqual(explicit.returncode, 0, explicit.stderr)
            self.assertEqual(explicit.stdout, run.stdout)

    def test_trace_help(self):
        run = self.run_trace("--help")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("[base exponent modulus]", run.stdout)
        self.assertIn("pow(42, 163, 31243)", run.stdout)

    def test_initial_reduction_is_visible(self):
        run = self.run_trace("-2", "1", "5")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("-2 % 5 = 3", run.stdout)
        self.assertIn("Reductions: 1", run.stdout)

    def test_invalid_inputs(self):
        cases = [
            (("2", "-1", "5"), "exponent must be nonnegative"),
            (("2", "1", "0"), "modulus must be positive"),
            (("2", "1", "-3"), "modulus must be positive"),
            (("abc", "1", "5"), "base"),
            (("2",), "exponent"),
            (("2", "1"), "modulus"),
            (("pow", "2", "1"), "modulus"),
            (("2", "1", "5", "6"), "unrecognized arguments"),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                run = self.run_trace(*args)
                self.assertEqual(run.returncode, 2)
                self.assertIn(message, run.stderr)
                self.assertNotIn("Traceback", run.stderr)
                self.assertEqual(run.stdout, "")

    def test_mismatch_fails_the_check(self):
        stderr = io.StringIO()
        with patch.object(sys, "argv", ["knoxbench", "trace", "pow", "2", "3", "5"]):
            with patch("knoxbench.__main__.pow", return_value=4, create=True):
                with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                    self.assertEqual(main(), 1)
        self.assertIn("Check failed", stderr.getvalue())
