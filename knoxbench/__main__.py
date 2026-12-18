"""Command-line entry point for Knoxbench."""

import argparse
import sys
from pathlib import Path

from .pow_bench import run_benchmark
from .pow_trace import PowTrace, trace_pow


def print_trace(base: int, exponent: int, modulus: int, trace: PowTrace) -> None:
    print(f"Reference trace for pow({base}, {exponent}, {modulus})")
    print("Left-to-right square-and-multiply. Python's internal steps may differ.")
    print(f"Exponent {exponent} = {exponent:#b} (bit 0 is rightmost)")
    print()

    first = f"bit[{exponent.bit_length() - 1}]=1" if exponent else "zero exp"
    print(f"{first}  start     {trace.start}")
    if trace.start != trace.initial_residue:
        print(f"          reduce    {trace.start} % {modulus} = {trace.initial_residue}")

    for step in trace.steps:
        bit = (exponent >> step.bit_index) & 1
        print(
            f"bit[{step.bit_index}]={bit}  {step.operation:8}  "
            f"{step.left} * {step.right} = {step.product}"
            f"  ->  {step.product} % {modulus} = {step.residue}"
        )

    print()
    print("Counts include each square, each extra multiply and each % shown.")
    print(f"Squarings: {trace.squarings}")
    print(f"Multiplications: {trace.multiplications}")
    print(f"Reductions: {trace.reductions}")
    print(f"Result: {trace.result}")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m knoxbench",
        description="Offline experiments with public toy inputs."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    trace_command = commands.add_parser("trace", help="show reference arithmetic steps")
    operations = trace_command.add_subparsers(required=True)
    power = operations.add_parser("pow", help="trace modular exponentiation")
    power.add_argument("base", type=int)
    power.add_argument("exponent", type=int, help="nonnegative integer")
    power.add_argument("modulus", type=int, help="positive integer")

    bench = commands.add_parser("bench", help="measure ordinary execution time")
    benchmarks = bench.add_subparsers(required=True)
    bench_pow = benchmarks.add_parser("pow", help="time built-in pow(42, 163, 31243)")
    bench_pow.add_argument("--repeat", type=int, default=20, help="batches (default 20)")
    bench_pow.add_argument(
        "--batch-size", type=int, default=1000, help="calls per batch (default 1000)"
    )
    bench_pow.add_argument("--csv", type=Path, help="save samples to a new CSV file")
    args = parser.parse_args()

    if args.command == "bench":
        try:
            run_benchmark(args.repeat, args.batch_size, args.csv)
        except FileExistsError:
            bench_pow.error(f"{args.csv} already exists. Choose a new --csv path.")
        except (ValueError, OSError) as error:
            bench_pow.error(str(error))
        except RuntimeError as error:
            print(f"Check failed: {error}", file=sys.stderr)
            return 1
        return 0

    try:
        trace = trace_pow(args.base, args.exponent, args.modulus)
        print_trace(args.base, args.exponent, args.modulus, trace)
    except ValueError as error:
        power.error(str(error))

    expected = pow(args.base, args.exponent, args.modulus)
    if trace.result != expected:
        print(f"Check failed: Python pow returned {expected}", file=sys.stderr)
        return 1
    print(f"Check: matches Python pow ({expected})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
