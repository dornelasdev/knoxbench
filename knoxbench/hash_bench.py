"""Measure complete hashlib calls over a fixed public in-memory payload."""

import csv
from pathlib import Path
from time import monotonic_ns
from typing import Optional

from .digest import ALGORITHMS
from .pow_bench import summarize


DEFAULT_BYTES = 1024
MAX_BYTES = 16 * 1024 * 1024
HASHES = {"sha256": "SHA-256", "sha3-256": "SHA3-256"}


def measure_batches(algorithm: str, payload: bytes, repeat: int, batch_size: int) -> list[int]:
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
    return samples


def run_hash_benchmark(
    repeat: int, batch_size: int, byte_count: int, csv_path: Optional[Path]
) -> None:
    if not 0 <= byte_count <= MAX_BYTES:
        raise ValueError(f"--bytes must be between 0 and {MAX_BYTES}")
    payload = b"a" * byte_count
    samples = {
        name: measure_batches(name, payload, repeat, batch_size) for name in HASHES
    }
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
