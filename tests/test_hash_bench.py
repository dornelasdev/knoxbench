import csv
import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

from knoxbench.__main__ import main
from knoxbench.hash_bench import MAX_BYTES, measure_batches, run_hash_benchmark


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "bench", "hash", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class HashBenchTests(unittest.TestCase):
    def test_complete_digest_calls_and_batch_boundaries(self):
        digest = Mock()
        with patch.dict("knoxbench.hash_bench.ALGORITHMS", sha256=digest):
            with patch("knoxbench.hash_bench.monotonic_ns", side_effect=[10, 30, 50, 90]):
                self.assertEqual(measure_batches("sha256", b"aaa", 2, 3), [20, 40])
        # One untimed reference and two batches of three calls.
        self.assertEqual(digest.call_args_list, [call(b"aaa")] * 7)
        self.assertEqual(digest.return_value.digest.call_count, 7)

    def test_inconsistent_digest_stops_run(self):
        digest = Mock()
        digest.return_value.digest.side_effect = [b"a", b"b"]
        with patch.dict("knoxbench.hash_bench.ALGORITHMS", sha256=digest):
            with self.assertRaisesRegex(RuntimeError, "inconsistent"):
                measure_batches("sha256", b"a", 1, 1)

    def test_same_payload_and_deterministic_summaries(self):
        stream = io.StringIO()
        with patch("knoxbench.hash_bench.measure_batches") as measure:
            measure.side_effect = [[20, 40, 80], [12, 14, 16]]
            with redirect_stdout(stream):
                run_hash_benchmark(3, 2, 5, None)
        self.assertEqual(measure.call_args_list, [
            call("sha256", b"aaaaa", 3, 2), call("sha3-256", b"aaaaa", 3, 2),
        ])
        self.assertIn("SHA-256  Median: 20.000 ns/call  MAD: 10.000 ns/call", stream.getvalue())
        self.assertIn("SHA3-256  Median: 7.000 ns/call  MAD: 1.000 ns/call", stream.getvalue())

    def test_csv_schema_rows_and_no_overwrite(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "hash.csv"
            run = run_cli("--bytes", "0", "-r", "2", "-b", "3", "-o", path)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stderr, "")
            self.assertNotIn(str(path), run.stdout)
            self.assertIn("CSV: 4 samples saved", run.stdout)
            with path.open(newline="") as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames, [
                    "batch", "elapsed_ns", "ns_per_call", "operation",
                    "payload_bytes", "repeat", "batch_size", "timer",
                ])
                rows = list(reader)
            self.assertEqual([(r["operation"], r["batch"]) for r in rows], [
                ("sha256", "1"), ("sha256", "2"), ("sha3-256", "1"), ("sha3-256", "2"),
            ])
            for row in rows:
                self.assertEqual(row["payload_bytes"], "0")
                self.assertEqual(row["timer"], "time.monotonic_ns")
                self.assertEqual((row["repeat"], row["batch_size"]), ("2", "3"))
                self.assertEqual(float(row["ns_per_call"]), int(row["elapsed_ns"]) / 3)
            original = path.read_bytes()
            again = run_cli("--repeat", "1", "--batch-size", "1", "--csv", path)
            self.assertEqual(again.returncode, 2)
            self.assertIn("already exists", again.stderr)
            self.assertEqual(path.read_bytes(), original)

    def test_default_payload_console_only(self):
        run = run_cli("--repeat", "1", "--batch-size", "2")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Payload: 1024 bytes", run.stdout)
        self.assertEqual(len(run.stdout.splitlines()), 3)
        for label in ("CSV:", "Machine:", "Processor:", "Python"):
            self.assertNotIn(label, run.stdout)

    def test_invalid_args_create_no_file(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "hash.csv"
            for args in (("--bytes", "-1"), ("--bytes", str(MAX_BYTES + 1)),
                         ("--bytes", "abc"), ("-r", "0"), ("-b", "-1"), ("file",)):
                with self.subTest(args=args):
                    self.assertEqual(run_cli(*args, "-o", path).returncode, 2)
                    self.assertFalse(path.exists())

    def test_existing_pow_routes_keep_defaults_and_flags(self):
        for args, expected in [
            ([], (20, 1000, None)),
            (["pow", "-b", "2", "-r", "3", "-o", "example.csv"], (3, 2, Path("example.csv"))),
        ]:
            with patch.object(sys, "argv", ["knoxbench", "bench", *args]):
                with patch("knoxbench.__main__.run_benchmark") as run:
                    self.assertEqual(main(), 0)
                    run.assert_called_once_with(*expected)
