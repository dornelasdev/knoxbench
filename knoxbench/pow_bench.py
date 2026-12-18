"""Batch timings for one fixed public example of Python's built-in pow."""

import csv
import platform
from pathlib import Path
from statistics import median
from time import monotonic_ns
from typing import Optional


WORKLOAD = (42, 163, 31243)


def measure_batches(repeat: int, batch_size: int) -> list[int]:
    """Return one elapsed time in nanoseconds per batch."""
    if repeat < 1:
        raise ValueError("--repeat must be positive")
    if batch_size < 1:
        raise ValueError("--batch-size must be positive")

    base, exponent, modulus = WORKLOAD
    calls = range(batch_size)
    samples = []
    for _ in range(repeat):
        start = monotonic_ns()
        for _ in calls:
            result = pow(base, exponent, modulus)
        end = monotonic_ns()

        if result != 9810:
            raise RuntimeError(f"unexpected pow result: {result}")
        samples.append(end - start)
    return samples


def summarize(ns_per_call: list[float]) -> tuple[float, float]:
    """Return the median and median absolute deviation of the batch means."""
    center = median(ns_per_call)
    return center, median(abs(value - center) for value in ns_per_call)


def run_benchmark(repeat: int, batch_size: int, csv_path: Optional[Path]) -> None:
    elapsed = measure_batches(repeat, batch_size)
    per_call = [duration / batch_size for duration in elapsed]
    center, mad = summarize(per_call)

    base, exponent, modulus = WORKLOAD
    metadata = {
        "operation": "pow",
        "base": base,
        "exponent": exponent,
        "modulus": modulus,
        "repeat": repeat,
        "batch_size": batch_size,
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "platform": platform.platform(),
        "machine": platform.machine() or "unknown",
        "processor": platform.processor() or "unknown",
        "timer": "time.monotonic_ns",
    }

    if csv_path is not None:
        with csv_path.open("x", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(
                output, fieldnames=["batch", "elapsed_ns", "ns_per_call", *metadata]
            )
            writer.writeheader()
            for batch, (duration, mean) in enumerate(zip(elapsed, per_call), start=1):
                writer.writerow(
                    dict(metadata, batch=batch, elapsed_ns=duration, ns_per_call=mean)
                )

    print(f"Built-in pow({base}, {exponent}, {modulus})")
    print(f"Batches: {repeat}  Calls per batch: {batch_size}")
    print(f"{metadata['python']} on {metadata['platform']}")
    print(f"Machine: {metadata['machine']}  Processor: {metadata['processor']}")
    print(f"Timer: {metadata['timer']}")
    print(f"Median: {center:.3f} ns/call")
    print(f"Median absolute deviation: {mad:.3f} ns/call")
    if csv_path is not None:
        print(f"CSV: {csv_path}")
