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

Run the correctness and CLI tests with `python3 -m unittest -v`.
