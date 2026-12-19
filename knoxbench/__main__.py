"""Command-line entry point for Knoxbench."""

import argparse
import sys
from pathlib import Path

from .pow_bench import WORKLOAD, run_benchmark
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
        description="Offline experiments with public toy inputs.",
        epilog="Try 'python3 -m knoxbench trace' or 'python3 -m knoxbench bench'.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    power = commands.add_parser(
        "trace",
        help=f"show the arithmetic steps for pow{WORKLOAD}",
        usage="%(prog)s [-h] [base exponent modulus]",
        description=f"Trace pow{WORKLOAD} by default, or supply all three integers.",
        epilog="The longer form 'trace pow base exponent modulus' also works.",
    )
    power.add_argument("base", type=int)
    power.add_argument("exponent", type=int, help="nonnegative integer")
    power.add_argument("modulus", type=int, help="positive integer")

    bench_pow = commands.add_parser(
        "bench",
        help=f"time built-in pow{WORKLOAD}",
        description=f"Time built-in pow{WORKLOAD}. Output goes to the console by default.",
        epilog="The longer form 'bench pow' accepts the same options.",
    )
    bench_pow.add_argument(
        "-r", "--repeat", type=int, default=20, help="batches (default 20)"
    )
    bench_pow.add_argument(
        "-b", "--batch-size", type=int, default=1000, help="calls per batch (default 1000)"
    )
    bench_pow.add_argument(
        "-o", "--csv", type=Path, metavar="FILE", help="save a new CSV file"
    )

    # Expand the example and strip only the legacy command prefix before parsing.
    argv = sys.argv[1:]
    if argv == ["trace"]:
        argv.extend(map(str, WORKLOAD))
    elif argv[:2] in (["trace", "pow"], ["bench", "pow"]):
        del argv[1]
    args = parser.parse_args(argv)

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
