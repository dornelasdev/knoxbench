# Knoxbench

Run commands from the repository root. Start with the catalog or jump to
a question below. Use only public toy numbers for the arithmetic trace,
which prints inputs and intermediate values.

## Which demo should I run?

```sh
uv run --offline python -m knoxbench demo list
```

Copy a command under the purpose that interests you. Commands without
`--extra` use the Python 3.9+ standard library and also work directly with
`python3 -m knoxbench`. For offline use, commands with `--extra` require
the pinned `cryptography` package to be installed or cached by uv.

| Explore | Start here |
| --- | --- |
| Bytes and formats | [SHA-256 padding](#how-does-sha-256-padding-cross-a-block-boundary) · [Key formats](#why-does-one-public-key-have-three-sizes) · [AEAD layout](#which-bytes-does-aes-gcm-return) |
| Arithmetic and runtime | [Power trace](#which-arithmetic-steps-produce-pow42-163-31243) · [Hash batches](#how-long-does-each-hash-take-on-the-same-public-payload) |
| Integrity | [File digest](#does-this-file-match-a-trusted-sha-256-digest) · [Signed artifact](#can-a-changed-artifact-match-a-digest-and-still-fail-verification) |
| Keys and encryption | [Key agreement](#can-two-peers-derive-the-same-key-independently) · [AES-GCM](#does-aes-gcm-return-plaintext-if-the-ciphertext-or-tag-changes) |
| Identity and trust | [Certificates](#can-an-expired-certificate-still-have-a-valid-signature) · [SSH host keys](#when-does-an-ssh-host-key-match) |
| Environment | [Verify the setup](#verify-the-setup) |

## Which arithmetic steps produce `pow(42, 163, 31243)`?

```sh
uv run python -m knoxbench trace
```

`trace` runs this example by default. To specify inputs, supply all three
integers with `uv run python -m knoxbench trace 42 163 31243`. The longer form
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

```sh
uv run python -m knoxbench bench
```

`bench` runs 20 batches of 1,000 calls and prints a summary without writing
a file. To save samples, add `-o run.csv` with a new filename.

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

## How long does each hash take on the same public payload?

```sh
uv run --offline python -m knoxbench bench hash --bytes 4096
```

`bench hash` builds one buffer of repeated ASCII `a` bytes before timing.
Use `--bytes` to change its length (default 1,024, range 0 to 16 MiB).
Each call computes a complete SHA-256 or SHA3-256 digest in memory.
Median and median absolute deviation (MAD) describe the batch averages
in nanoseconds per call. Results describe this run only.

Use the same `-r` and `-b` settings as `bench pow`. Add `-o hash.csv` for a
new file with one row per algorithm per batch. Only workload settings,
algorithm names, timer and measurements are recorded.

### How do the timings settle as batches finish?

```sh
uv run --offline python -m knoxbench bench hash --live
```

Each algorithm gets one updating terminal line. The median and MAD use
all completed batch averages for that algorithm, in nanoseconds per call.
Long runs refresh at roughly one-percent intervals. Redirected output
uses plain text with at most five progress lines per algorithm.

Use `--live` for observation. Updates happen after the batch timer stops,
but printing can still affect scheduling and thermal conditions for later
batches. Omit `--live` for cleaner comparisons. The final summary, CSV
columns and `--bytes`, `-r`, `-b` and `-o` options stay the same.

## How does SHA-256 padding cross a block boundary?

```sh
uv run --offline python -m knoxbench demo sha256-padding
```

For these whole-byte examples, count one `0x80` byte, enough zero bytes
to fill the gap, then eight bytes for the original bit count in big-endian
order (BE). At 55 input bytes, all three parts fit in one 64-byte block.
At 56, they need two blocks.

The table illustrates the padding rules. It does not trace `hashlib`.
The digest comes from passing the original `abc` directly to `hashlib.sha256`.

## Does this file match a trusted SHA-256 digest?

```sh
uv run python -m knoxbench digest tests/fixtures/abc.txt
uv run python -m knoxbench digest tests/fixtures/abc.txt --verify ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

By default, `digest` reads one local file in chunks and prints its SHA-256 in hex.
The fixture contains just the three bytes `abc`. With `--verify`, exit status
`0` means match, `1` means mismatch and `2` means invalid input or a file error.
Authenticity depends on getting the expected digest from a trusted source.
Use a dedicated password hashing tool for passwords.

## Does SHA3-256 produce the same digest for `abc`?

```sh
uv run --offline python -m knoxbench digest --algorithm sha3-256 tests/fixtures/abc.txt
```

The same three bytes produce a different 32-byte digest with SHA3-256.
The expected result is
`3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532`.
Use `--verify HEX` with the algorithm that produced your reference.
Omitting `--algorithm` keeps SHA-256 as the default.

## What does a shared key add to a SHA-256 digest?

```sh
uv run --offline python -m knoxbench demo hmac-sha256
```

Anyone can recompute SHA-256 after editing a message. An HMAC-SHA256 tag
also takes 32 bytes, but verifying it requires the shared key. The demo
checks the original tag against the same message, a one-byte change and
a different key. Only the original message with the original key passes.
The temporary keys stay in memory.

## What happens if only the PBKDF2 salt changes?

```sh
uv run --offline python -m knoxbench demo pbkdf2
```

PBKDF2-HMAC-SHA256 derives 32 bytes twice from the same public example.
The results match. Changing one byte of the 16-byte salt changes the result.

The salt distinguishes derivations and can be stored openly. The password
is the input that would normally stay secret. Here all inputs are public
and fixed for repeatability. The 100,000 iterations are a demo setting.

## Does encrypting the same message twice give the same ciphertext?

The toy `pow` trace shows arithmetic. This optional demo uses the
[`cryptography` RSA API](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/#encryption)
with a fresh in-memory RSA-2048 key (exponent 65537). OAEP uses fresh
randomness for each encryption. Both ciphertexts decrypt to the same fixed bytes.

The `rsa` extra requires Python 3.9.2+ and pins `cryptography` to 51.0.1.

```sh
uv run --extra rsa python -m knoxbench demo rsa
```

With SHA-256 for OAEP and MGF1, [RFC 8017 §7.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1)
limits the message to `256 - 2 × 32 - 2 = 190` bytes. The library rejects 191 bytes.

## How can a recipient check a signed message without decrypting it?

```sh
uv run --offline --extra rsa-pss python -m knoxbench demo rsa-pss
```

`demo rsa` uses RSA-OAEP to encrypt a message for the recipient. Here a
fresh RSA-2048 private key signs public bytes with
[RSA-PSS](https://www.rfc-editor.org/rfc/rfc8017#section-8.1), SHA-256 and
MGF1-SHA256. The public key verifies the 256-byte signature against the
original message. Append one byte and the same signature fails. The
message stays readable throughout.

## Does AES-GCM return plaintext if the ciphertext or tag changes?

```sh
uv run --extra aes-gcm python -m knoxbench demo aes-gcm
```

The demo encrypts a fixed synthetic message once with a fresh in-memory
AES-256 key and a random 12-byte nonce. It checks that the original decrypts,
then changes one ciphertext byte and one tag byte in separate copies.
The [`AESGCM` API](https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM)
appends a 16-byte tag. Both changed copies must raise `InvalidTag` without
returning plaintext. Only sizes and check results are printed.

The `aes-gcm` extra uses the same Python minimum and `cryptography` pin as `rsa`.

## Which bytes does AES-GCM return?

```sh
uv run --offline --extra aead-layout python -m knoxbench demo aead-layout
```

The demo uses a temporary AES-256 key and a fresh 12-byte nonce. The nonce
must be unique for that key. The 8 bytes of additional authenticated data
(AAD) remain public. Both are separate inputs to encryption and decryption.

For a 14-byte message, `AESGCM.encrypt()` returns 14 ciphertext bytes followed
by a 16-byte authentication tag. Decryption checks the intact output and
the AAD. Changing only the AAD causes `InvalidTag`. The offsets describe the
library's return value, with no file or network format implied.

## Can a public header stay readable and still be authenticated?

```sh
uv run --offline --extra chacha20-poly1305 python -m knoxbench demo chacha20-poly1305
```

ChaCha20-Poly1305 encrypts a fixed message with a fresh in-memory key and
12-byte nonce. The public header `record-1` travels separately as associated
data. Changing only that header to `record-2` makes decryption raise
`InvalidTag`. Changing the ciphertext or the 16-byte tag independently has
the same effect. Only the original combination returns the message.

## Does the same signature verify after a message changes?

```sh
uv run --extra ed25519 python -m knoxbench demo ed25519
```

The [Ed25519 demo](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/ed25519/)
signs a fixed synthetic message with a fresh in-memory key. The public key
verifies the original. Appending one byte makes verification of the same
signature raise `InvalidSignature`. The CLI prints only the two outcomes.

## Can a changed artifact match a digest and still fail verification?

```sh
uv run --offline --extra signed-artifact python -m knoxbench demo signed-artifact
```

A fresh Ed25519 key signs the exact bytes of the bundled
[sample artifact](knoxbench/fixtures/sample-artifact.txt) once. Appending
one byte to an in-memory copy breaks both the original SHA-256 match and
the signature check. Recomputing the digest restores the match. The
original signature still fails.

A digest needs a trusted reference. A signature needs a trusted public
key. This demo assumes that key is trusted and writes no signed files.

## Can two peers derive the same key independently?

```sh
uv run --extra x25519 python -m knoxbench demo x25519
```

Two local peers generate independent ephemeral [X25519](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/x25519/)
keypairs. Each uses the other peer's public key and applies
[HKDF-SHA256](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/#hkdf)
to its shared secret with the same fresh salt and context. The CLI reports
whether the 32-byte keys match without printing either key.

Key agreement alone cannot authenticate the peers. This in-memory demo
does not implement SSH.

## What must two parties exchange to establish a shared key with ML-KEM?

```sh
uv run --offline --extra ml-kem python -m knoxbench demo ml-kem
```

With ML-KEM-768 ([NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)),
the recipient supplies a 1,184-byte public key. Encapsulation gives the
sender a 32-byte shared key and a 1,088-byte ciphertext. Only that
ciphertext goes back to the recipient, who decapsulates it to recover the
same key. Both roles run in memory using `cryptography`. The demo checks
agreement without authenticating either party.

## Will a signed update still verify if its version number changes?

```sh
uv run --offline --extra ml-dsa python -m knoxbench demo ml-dsa
```

The demo signs `Knoxbench update 1` once with a fresh ML-DSA-65 key
([NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)). The verifier
loads the 1,952-byte public key and checks the 3,309-byte signature.
It accepts the original message and rejects `Knoxbench update 2` with
the same signature. The demo assumes the verifier trusts the public key.

## Can an expired certificate still have a valid signature?

```sh
uv run --offline --extra x509 python -m knoxbench demo x509
```

The **subject** names the holder of the certificate's public key. The
**issuer** signs the certificate, binding that name to the key. Both
use Ed25519 here, with separate keys. The issuer signature verifies even
after the certificate's validity window ends on December 31, 2030.

Two fixed UTC dates make the time check repeatable. This synthetic example
checks only direct issuance and dates. It makes no TLS connection and
does not establish chain trust or check a hostname.

## Why does one public key have three sizes?

```sh
uv run --offline --extra key-formats python -m knoxbench demo key-formats
```

The [bundled public fixture](knoxbench/fixtures/synthetic_host_ed25519.pub)
contains a 32-byte Ed25519 key. SubjectPublicKeyInfo (SPKI) adds the
algorithm identifier and structure, giving 44 bytes in binary DER.
PEM encodes those DER bytes in Base64 and adds text delimiters and line
breaks. Base64 is reversible without a key and provides no confidentiality.

The demo reloads all three forms with `cryptography` and compares each
with the same original public key.

## How does an Ed25519 seed become an SSH public key?

```sh
uv run --offline --extra ssh-public-key python -m knoxbench demo ssh-public-key
```

**Test only.** The 32-byte seed in [RFC 8032 §7.1, test 1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
is public. Never use it for an identity. The demo accepts no inputs and needs
the pinned `cryptography` package installed or cached by uv.

1. [Ed25519 in `cryptography`](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/ed25519/)
   derives the public key. As [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5)
   describes, Ed25519 expands the seed with SHA-512 and uses a value from
   that expansion to multiply a fixed base point. The resulting point
   encodes to 32 public bytes. Knoxbench checks those bytes against the RFC.
2. The library serializes the key in OpenSSH format. Knoxbench checks it
   against the bundled host key and decodes the Base64 field. The binary
   blob contains two strings, each prefixed by a four-byte big-endian length.

   ```text
   0000000b | ssh-ed25519 | 00000020 | raw public key
    4 bytes      11 bytes    4 bytes      32 bytes
   ```

   The public key starts at offset 19 and fills the rest of the 51-byte blob.
3. SHA-256 hashes the whole blob. OpenSSH displays the 32-byte digest in
   unpadded Base64. Compare the `SHA256:` line with both commands below.

## What does an SSH host fingerprint identify?

```sh
uv run --offline --extra ssh-fingerprint python -m knoxbench demo ssh-fingerprint
ssh-keygen -lf knoxbench/fixtures/synthetic_host_ed25519.pub
```

The offline command needs the existing `cryptography` pin installed or cached
by uv. Compare the two `SHA256:` values. Both commands use the bundled synthetic
host key, built from the public bytes of RFC 8032 §7.1, test 1. The demo
accepts no key path or hostname and makes no connection.

The [OpenSSH fingerprint](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.ssh_key_fingerprint)
hashes the 51-byte binary SSH public key blob. It contains two length-prefixed
fields, the `ssh-ed25519` algorithm name and the 32-byte public key. The text
label, Base64 formatting and comment are excluded. OpenSSH displays the
SHA-256 digest in unpadded Base64.

In mi-term, compare the full fingerprint with an independently trusted
reference for that host, such as one supplied by its administrator. Agreement
between these two commands checks the calculation only.

## When does an SSH host key match?

```sh
uv run --offline --extra ssh-trust python -m knoxbench demo ssh-trust
```

The demo compares each presented fingerprint with a fixed reference for
the exact fictional hostname. Only `build.invalid` has a trusted reference.

| State | Example | Decision |
| --- | --- | --- |
| MATCH | `build.invalid` presents its trusted key. | Continue. |
| UNKNOWN | `new.invalid` presents the same key. | Pause and verify it against an independent, trusted reference. Never auto-accept. |
| CHANGED | `build.invalid` presents a different key. | Stop. Keep the saved reference and do not bypass the mismatch. |

The two bundled Ed25519 public keys come from RFC 8032 §7.1, tests 1 and 2.
This policy example makes no connection, parses no `known_hosts` file and
saves no changes. Exit status `0` means all three decisions were demonstrated.

## Why is presenting an allowed public key insufficient?

```sh
uv run --offline --extra ssh-client-auth python -m knoxbench demo ssh-client-auth
```

This offline illustration uses two fresh Ed25519 key pairs in memory and
a fixed message. It accepts no inputs. The pinned `cryptography` package
must be installed or cached by uv.

- **Authorization** asks whether the public key is allowed. Only the first
  key is on the demo's list. Anyone could present its 32 public bytes.
- **Proof of possession** uses a signature to show that someone with the
  matching private key signed the message. Checking the same 64-byte
  signature against an altered message or a different public key fails.
  The second key's own signature verifies, yet that key remains unlisted.

A fixed message cannot establish who is present now. The demo has no SSH
handshake, client or server and performs no login. Exit status `0` means
all five checks gave their expected results.

## How can two peers agree on a different key for each direction?

```sh
uv run --offline --extra ssh-session-keys python -m knoxbench demo ssh-session-keys
```

Both peers use fresh X25519 key pairs, the same salt and HKDF-SHA256.
The public label `knoxbench/session/A-to-B` gives A's send key and B's
receive key. Switching to `knoxbench/session/B-to-A` gives a different
32-byte key for the reply. Each direction must pass an AES-GCM round trip
with its own fresh nonce.

This offline example illustrates direction only. It implements neither the
SSH handshake nor the SSH key derivation function. Peer identities remain
unauthenticated.

## Verify the setup

Check the lockfile, sync the project environment and run the full suite.

```sh
uv lock --check
uv sync --locked --all-extras
uv run --locked --all-extras python -m unittest -v
```

Without `cryptography`, only the tests that require it are skipped.
