"""Measure complete hashlib calls over a fixed public in-memory payload."""

import csv
import sys
from pathlib import Path
from time import monotonic_ns
from typing import Callable, Optional, TextIO

from .digest import ALGORITHMS
from .pow_bench import summarize


DEFAULT_BYTES = 1024
MAX_BYTES = 16 * 1024 * 1024
HASHES = {"sha256": "SHA-256", "sha3-256": "SHA3-256"}


class _LiveProgress:
    """One algorithm per line on terminals, sparse snapshots in logs."""

    def __init__(self, name: str, repeat: int, batch_size: int, stream: TextIO):
        self.label = HASHES[name]
        self.repeat = repeat
        self.batch_size = batch_size
        self.stream = stream
        self.tty = stream.isatty()
        self.width = 0
        self.means: list[float] = []
        # Always show the first batch. Bound redraws and repeated median work
        # on long runs. In logs the other snapshots are at quarter intervals.
        steps = 100 if self.tty else 4
        self.snapshots = {1} | {
            (i * repeat + steps - 1) // steps for i in range(1, steps + 1)
        }

    def update(self, elapsed_ns: int) -> None:
        self.means.append(elapsed_ns / self.batch_size)
        batch = len(self.means)
        if batch not in self.snapshots:
            return

        center, mad = summarize(self.means)
        line = (
            f"{self.label:<8}  Batch {batch:>{len(str(self.repeat))}}/{self.repeat}  "
            f"Median {center:9.3f} ns/call  MAD {mad:8.3f} ns/call"
        )
        if self.tty:
            # Overwrite only this line. Never hide the cursor or change terminal modes.
            self.width = max(self.width, len(line))
            print("\r" + line.ljust(self.width), end="", file=self.stream, flush=True)
        else:
            print(line, file=self.stream, flush=True)

    def close(self) -> None:
        if self.width:
            print(file=self.stream, flush=True)
            self.width = 0


def measure_batches(
    algorithm: str, payload: bytes, repeat: int, batch_size: int,
    *, on_batch: Optional[Callable[[int], None]] = None,
) -> list[int]:
    if repeat < 1:
        raise ValueError("--repeat must be positive")
    if batch_size < 1:
        raise ValueError("--batch-size must be positive")

    digest = ALGORITHMS[algorithm]
    expected = digest(payload).digest()
    calls = range(batch_size)
    samples = []
    for _ in range(repeat):
        start = monotonic_ns()
        for _ in calls:
            result = digest(payload).digest()
        elapsed = monotonic_ns() - start
        if result != expected:
            raise RuntimeError(f"inconsistent {algorithm} digest")
        samples.append(elapsed)
        if on_batch is not None:
            on_batch(elapsed)
    return samples


def run_hash_benchmark(
    repeat: int, batch_size: int, byte_count: int, csv_path: Optional[Path],
    *, live: bool = False,
) -> None:
    if not 0 <= byte_count <= MAX_BYTES:
        raise ValueError(f"--bytes must be between 0 and {MAX_BYTES}")
    payload = b"a" * byte_count
    samples = {}
    for name in HASHES:
        if not live:
            samples[name] = measure_batches(name, payload, repeat, batch_size)
            continue

        progress = _LiveProgress(name, repeat, batch_size, sys.stdout)
        try:
            samples[name] = measure_batches(
                name, payload, repeat, batch_size, on_batch=progress.update
            )
        finally:
            progress.close()

    if csv_path is not None:
        with csv_path.open("x", encoding="utf-8", newline="") as output:
            writer = csv.writer(output)
            writer.writerow([
                "batch", "elapsed_ns", "ns_per_call", "operation", "payload_bytes",
                "repeat", "batch_size", "timer",
            ])
            for name, durations in samples.items():
                for batch, ns in enumerate(durations, start=1):
                    writer.writerow([
                        batch, ns, ns / batch_size, name, byte_count,
                        repeat, batch_size, "time.monotonic_ns",
                    ])

    print(f"Payload: {byte_count} bytes  Batches: {repeat}  Calls per batch: {batch_size}")
    for name, durations in samples.items():
        median, mad = summarize([ns / batch_size for ns in durations])
        print(f"{HASHES[name]}  Median: {median:.3f} ns/call  MAD: {mad:.3f} ns/call")
    if csv_path is not None:
        print(f"CSV: {len(samples) * repeat} samples saved")
