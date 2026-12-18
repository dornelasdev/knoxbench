# Knoxbench

## Which arithmetic steps produce `pow(42, 163, 31243)`?

Run from the repository root with Python 3.9+ and the standard library.
Use only public toy numbers. The trace prints inputs and intermediate values.

```sh
python3 -m knoxbench trace pow 42 163 31243
```

The reference algorithm reads `10100011` from left to right. The leading
`1` sets the accumulator to 42. Each remaining bit gives one square, and
each remaining `1` also gives one multiplication by the reduced base.
Every product gets a modular reduction, even if the value stays the same.

```text
Squarings: 7
Multiplications: 3
Reductions: 10
Result: 9810
Check: matches Python pow (9810)
```

The counts describe this reference algorithm only. Python's built-in
`pow` checks the final value. Its internal execution is outside the trace.

The CLI accepts an integer base, a nonnegative exponent and a positive
modulus. Exponent zero starts at 1 and skips the loop. An initial reduction
counts only when the starting value is outside `[0, modulus)`.

## How long does Python's built-in `pow(42, 163, 31243)` take here?

```sh
python3 -m knoxbench bench pow --repeat 20 --batch-size 1000 --csv pow.csv
```

Each batch times a Python loop of 1,000 calls with `time.monotonic_ns()`.
The loop overhead is included. The final result of each batch is checked
after timing. The benchmark runs the same public inputs every time, with
no tracing or I/O in the timed loop.

Divide each batch duration by its call count to get its average in ns/call.
The summary reports the median of those averages and their median absolute
deviation (MAD), a measure of how far they typically fall from the median.

The CSV records one row per batch with raw nanoseconds, ns/call, inputs,
batch settings, Python, platform, processor and timer. Choose a new path
for each run or omit `--csv` for console output only. Both counts must be
positive. These measurements describe ordinary runtime on this machine.

Run the correctness and CLI tests with `python3 -m unittest -v`.
