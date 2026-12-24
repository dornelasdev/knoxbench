import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from knoxbench.__main__ import main
from knoxbench.hash_bench import measure_batches, run_hash_benchmark


class Terminal(io.StringIO):
    def isatty(self):
        return True


def run_cli(*args):
    # Capture raw bytes so newline translation cannot hide carriage returns.
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "knoxbench", "bench", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True,
    )


class LiveHashTests(unittest.TestCase):
    def test_slow_renderer_only_runs_after_each_timer_stops(self):
        now = 0
        timing = False
        events = []

        def clock():
            nonlocal timing
            timing = not timing
            events.append("start" if timing else "stop")
            return now

        def digest():
            nonlocal now
            now += 10
            return b"fixed"

        def render(elapsed):
            nonlocal now
            self.assertFalse(timing)
            events.append(("render", elapsed))
            now += 100_000

        algorithm = Mock()
        algorithm.return_value.digest.side_effect = digest
        with patch.dict("knoxbench.hash_bench.ALGORITHMS", sha256=algorithm):
            with patch("knoxbench.hash_bench.monotonic_ns", side_effect=clock):
                samples = measure_batches("sha256", b"aaa", 2, 3, on_batch=render)
        self.assertEqual(samples, [30, 30])
        self.assertEqual(events, ["start", "stop", ("render", 30)] * 2)

    def test_failed_batch_never_reaches_renderer(self):
        algorithm = Mock()
        algorithm.return_value.digest.side_effect = [b"a", b"b"]
        render = Mock()
        with patch.dict("knoxbench.hash_bench.ALGORITHMS", sha256=algorithm):
            with self.assertRaises(RuntimeError):
                measure_batches("sha256", b"a", 1, 1, on_batch=render)
        render.assert_not_called()

    def test_running_statistics_include_unprinted_samples_and_reset_between_hashes(self):
        durations = [2, 6, 100, 10, 14, 18, 22, 26] + [200] * 8
        ticks = [t for i, d in enumerate(durations) for t in (i * 1000, i * 1000 + d)]
        with TemporaryDirectory() as tmp:
            normal, live = io.StringIO(), io.StringIO()
            plain_csv, live_csv = Path(tmp) / "plain.csv", Path(tmp) / "live.csv"
            for stream, path, enabled in ((normal, plain_csv, False), (live, live_csv, True)):
                with patch("knoxbench.hash_bench.monotonic_ns", side_effect=ticks):
                    with redirect_stdout(stream):
                        run_hash_benchmark(8, 2, 3, path, live=enabled)
            self.assertEqual(live_csv.read_bytes(), plain_csv.read_bytes())
        self.assertTrue(live.getvalue().endswith(normal.getvalue()))
        rows = [" ".join(line.split()) for line in live.getvalue().splitlines()[:10]]
        self.assertEqual(rows[2], "SHA-256 Batch 4/8 Median 4.000 ns/call MAD 2.000 ns/call")
        self.assertEqual(rows[4], "SHA-256 Batch 8/8 Median 8.000 ns/call MAD 4.000 ns/call")
        self.assertEqual(rows[5], "SHA3-256 Batch 1/8 Median 100.000 ns/call MAD 0.000 ns/call")

    def test_tty_overwrites_one_line_per_algorithm_then_starts_summary(self):
        output = Terminal()
        with redirect_stdout(output):
            run_hash_benchmark(3, 1, 16, None, live=True)
        first, second, summary = output.getvalue().split("\n", 2)
        for label, line in (("SHA-256", first), ("SHA3-256", second)):
            self.assertEqual(line.count("\r"), 3)
            self.assertTrue(line.startswith("\r" + label))
            self.assertIn("Batch 3/3", line)
        self.assertTrue(summary.startswith("Payload: 16 bytes"))

    def test_interrupt_and_failure_end_the_live_line_without_summary_or_csv(self):
        cases = [(KeyboardInterrupt(), 130, "interrupted"), (RuntimeError("test"), 1, "Check failed")]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "interrupted.csv"
            argv = ["knoxbench", "bench", "hash", "--live", "-r", "3", "-b", "1", "-o", str(path)]
            for error, code, message in cases:
                with self.subTest(error=error), patch.object(sys, "argv", argv):
                    out, err = Terminal(), io.StringIO()
                    with patch("knoxbench.hash_bench.monotonic_ns", side_effect=[10, 14, error]):
                        with redirect_stdout(out), redirect_stderr(err):
                            self.assertEqual(main(), code)
                    self.assertIn("Batch 1/3", out.getvalue())
                    self.assertTrue(out.getvalue().endswith("\n"))
                    self.assertNotIn("Payload:", out.getvalue())
                    self.assertNotIn("saved", out.getvalue())
                    self.assertIn(message, err.getvalue())
                    self.assertFalse(path.exists())

    def test_redirected_progress_is_bounded_plain_text(self):
        run = run_cli("hash", "--live", "--repeat", "103", "--batch-size", "1", "--bytes", "0")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, b"")
        self.assertTrue(all(b == 10 or 32 <= b < 127 for b in run.stdout))
        lines = run.stdout.splitlines()
        self.assertEqual(len(lines), 13)
        for label in (b"SHA-256", b"SHA3-256"):
            rows = [line for line in lines[:-3] if line.startswith(label)]
            self.assertEqual(len(rows), 5)
            self.assertIn(b"1/103", rows[0])
            self.assertIn(b"103/103", rows[-1])

    def test_closed_pipe_stops_cleanly_without_csv(self):
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as output, TemporaryDirectory() as tmp:
            path = Path(tmp) / "stopped.csv"
            run = subprocess.run(
                [sys.executable, "-E", "-S", "-m", "knoxbench", "bench", "hash",
                 "--live", "-r", "2", "-b", "1", "-o", path],
                cwd=Path(__file__).resolve().parents[1], stdout=output, stderr=subprocess.PIPE,
            )
            self.assertEqual(run.returncode, 1)
            self.assertEqual(run.stderr, b"")
            self.assertFalse(path.exists())

    def test_hash_only_and_invalid_options(self):
        self.assertIn(b"--live", run_cli("hash", "--help").stdout)
        for args in ((), ("pow",), ("hash", "-r", "0"), ("hash", "--bytes", "-1")):
            with self.subTest(args=args):
                run = run_cli(*args, "--live")
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, b"")
                self.assertIn(b"error:", run.stderr)
