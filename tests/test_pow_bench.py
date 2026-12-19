import csv
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from knoxbench.pow_bench import measure_batches, summarize


class PowBenchmarkTests(unittest.TestCase):
    def test_batch_durations_and_workload(self):
        ticks = [100, 160, 400, 490]
        with patch("knoxbench.pow_bench.monotonic_ns", side_effect=ticks) as clock:
            with patch("knoxbench.pow_bench.pow", create=True, return_value=9810) as power:
                self.assertEqual(measure_batches(2, 3), [60, 90])
        self.assertEqual(clock.call_count, 4)
        self.assertEqual(power.call_args_list, [call(42, 163, 31243)] * 6)

    def test_failed_result_check(self):
        with patch("knoxbench.pow_bench.pow", create=True, return_value=0):
            with self.assertRaisesRegex(RuntimeError, "unexpected pow result"):
                measure_batches(1, 1)

    def test_median_and_median_absolute_deviation(self):
        self.assertEqual(summarize([8, 1, 3, 2]), (2.5, 1))
        self.assertEqual(summarize([1, 100, 3]), (3, 2))
        self.assertEqual(summarize([1.5]), (1.5, 0))


class PowBenchmarkCliTests(unittest.TestCase):
    def run_bench(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "knoxbench", "bench", *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
        )

    def test_csv_and_summary(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "samples.csv"
            run = self.run_bench("-r", "3", "-b", "7", "-o", path)
            self.assertEqual(run.returncode, 0, run.stderr)
            with path.open(encoding="utf-8", newline="") as source:
                reader = csv.DictReader(source)
                self.assertEqual(reader.fieldnames, [
                    "batch", "elapsed_ns", "ns_per_call", "operation", "base",
                    "exponent", "modulus", "repeat", "batch_size", "python",
                    "platform", "machine", "processor", "timer",
                ])
                rows = list(reader)

        self.assertEqual(len(rows), 3)
        means = []
        for index, row in enumerate(rows, start=1):
            self.assertEqual(int(row["batch"]), index)
            self.assertEqual(row["operation"], "pow")
            self.assertEqual((row["base"], row["exponent"], row["modulus"]),
                             ("42", "163", "31243"))
            self.assertEqual((row["repeat"], row["batch_size"]), ("3", "7"))
            self.assertEqual(row["timer"], "time.monotonic_ns")
            for key in ("python", "platform", "machine", "processor", "timer"):
                self.assertTrue(row[key])
                self.assertIn(row[key], run.stdout)
            mean = int(row["elapsed_ns"]) / 7
            self.assertEqual(float(row["ns_per_call"]), mean)
            means.append(mean)

        center, mad = summarize(means)
        self.assertIn(f"Median: {center:.3f} ns/call", run.stdout)
        self.assertIn(f"Median absolute deviation: {mad:.3f} ns/call", run.stdout)
        self.assertNotIn("Reference trace", run.stdout)

    def test_bench_help(self):
        run = self.run_bench("--help")
        self.assertEqual(run.returncode, 0, run.stderr)
        for flag in ("-r", "--repeat", "-b", "--batch-size", "-o", "--csv"):
            self.assertIn(flag, run.stdout)

    def test_console_only(self):
        run = self.run_bench()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Built-in pow(42, 163, 31243)", run.stdout)
        self.assertIn("Batches: 20  Calls per batch: 1000", run.stdout)
        self.assertNotIn("CSV:", run.stdout)

    def test_legacy_long_options(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "samples.csv"
            run = self.run_bench("pow", "--repeat", "1", "--batch-size", "5", "--csv", path)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("Batches: 1  Calls per batch: 5", run.stdout)
            self.assertTrue(path.is_file())

    def test_invalid_arguments_do_not_create_csv(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "samples.csv"
            for args in [
                ("--repeat", "0"), ("--repeat", "-2"), ("--repeat", "abc"),
                ("--batch-size", "0"), ("--batch-size", "-1"), ("--batch-size", "1.5"),
                ("-r", "0"), ("-b", "-1"), ("2", "3", "5"),
            ]:
                with self.subTest(args=args):
                    run = self.run_bench(*args, "--csv", path)
                    self.assertEqual(run.returncode, 2)
                    self.assertIn("error:", run.stderr)
                    self.assertNotIn("Traceback", run.stderr)
                    self.assertFalse(path.exists())

    def test_existing_csv_is_unchanged(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "existing.csv"
            path.write_bytes(b"keep this file")
            run = self.run_bench("--repeat", "1", "--batch-size", "1", "--csv", path)
            self.assertEqual(run.returncode, 2)
            self.assertIn("already exists", run.stderr)
            self.assertEqual(path.read_bytes(), b"keep this file")
