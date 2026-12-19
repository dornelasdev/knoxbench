# Knoxbench

Run from the repository root. `trace` and `bench` need only Python 3.9+ and its standard library.
Use only public toy numbers. The trace prints inputs and intermediate values.

```sh
python3 -m knoxbench trace
python3 -m knoxbench bench
```

## Which arithmetic steps produce `pow(42, 163, 31243)`?

`trace` runs this example by default. To specify inputs, supply all three
integers with `python3 -m knoxbench trace 42 163 31243`. The longer form
`trace pow 42 163 31243` also works.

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

`bench` runs 20 batches of 1,000 calls and prints a summary without writing
a file. To save samples, choose a new filename.

```sh
python3 -m knoxbench bench -o run.csv
```

Use `-r` or `--repeat` for batches, `-b` or `--batch-size` for calls per
batch and `-o` or `--csv` for the output path. Both counts must be positive.
The longer form `bench pow` accepts the same options.

Each batch times a Python loop of 1,000 calls with `time.monotonic_ns()`.
The loop overhead is included. The final result of each batch is checked
after timing. The benchmark runs the same public inputs every time, with
no tracing or I/O in the timed loop.

Divide each batch duration by its call count to get its average in ns/call.
The summary reports the median of those averages and their median absolute
deviation (MAD), a measure of how far they typically fall from the median.

The CSV records one row per batch with raw nanoseconds, ns/call, inputs,
batch settings, Python, platform, processor and timer. Existing files are
never overwritten.

## Does encrypting the same message twice give the same ciphertext?

The toy `pow` trace shows arithmetic. This optional demo uses the
[`cryptography` RSA API](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/#encryption)
with a fresh in-memory RSA-2048 key (exponent 65537). OAEP uses fresh
randomness for each encryption. Both ciphertexts decrypt to the same fixed bytes.

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements-rsa.txt
python3 -m knoxbench demo rsa
```

With SHA-256 for OAEP and MGF1, [RFC 8017 §7.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1)
limits the message to `256 - 2 × 32 - 2 = 190` bytes. The library rejects 191 bytes.

Run `python3 -m unittest -v` in the activated environment for all tests.
Without `cryptography`, the tests that require it are skipped.
