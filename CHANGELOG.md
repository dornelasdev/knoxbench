# Changelog

## Unreleased

- Compute a file's SHA-256 with `uv run python -m knoxbench digest tests/fixtures/abc.txt`. Add `--verify HEX` to check a trusted digest.
- Run `uv run --extra ed25519 python -m knoxbench demo ed25519` to see an Ed25519 signature verify for the original message and fail after a one-byte change.
- Run `uv run --extra x25519 python -m knoxbench demo x25519` to check that two local peers derive matching keys with X25519 and HKDF-SHA256. Peer identities remain unauthenticated.
- Compare the synthetic Ed25519 host key fingerprint with OpenSSH using the [offline SSH demo](README.md#what-does-an-ssh-host-fingerprint-identify).
- Run the [offline SSH host trust demo](README.md#when-does-an-ssh-host-key-match) to compare a trusted match, an unknown host and a changed key using bundled public fixtures.
- Run `uv run --offline --extra ssh-public-key python -m knoxbench demo ssh-public-key` to follow RFC 8032 test 1 from a published test seed to the bundled Ed25519 host key, its SSH byte layout and its fingerprint.
- Run `uv run --offline --extra ssh-client-auth python -m knoxbench demo ssh-client-auth` to see why presenting an allowed public key alone cannot prove possession of the matching Ed25519 private key.
- Check matching send and receive keys and authenticated round trips in both directions with the [offline session key demo](README.md#how-can-two-peers-agree-on-a-different-key-for-each-direction).
- Run `uv run --offline python -m knoxbench demo hmac-sha256` to check a shared-key tag against the original message, a changed copy and a different key.
- Compute or verify SHA3-256 with `uv run --offline python -m knoxbench digest --algorithm sha3-256 tests/fixtures/abc.txt`. The default remains SHA-256.
- Run `uv run --offline --extra chacha20-poly1305 python -m knoxbench demo chacha20-poly1305` to check that changing the public header, ciphertext or tag prevents decryption.
- Run `uv run --offline python -m knoxbench demo pbkdf2` to compare repeated PBKDF2-HMAC-SHA256 derivations before and after changing only the public salt.
- Run `uv run --offline --extra rsa-pss python -m knoxbench demo rsa-pss` to verify one signature against the original and changed messages alongside the existing RSA-OAEP encryption example.
- Run `uv run --offline --extra ml-kem python -m knoxbench demo ml-kem` to see the ML-KEM-768 public key and ciphertext lengths and confirm shared-key agreement (FIPS 203).
- Run `uv run --offline --extra ml-dsa python -m knoxbench demo ml-dsa` to verify an ML-DSA-65 signature and see a one-byte message change fail verification (FIPS 204).
- Browse runnable commands by purpose with `uv run --offline python -m knoxbench demo list`, including each required uv extra.
- Time SHA-256 and SHA3-256 over the same synthetic bytes with `uv run --offline python -m knoxbench bench hash --bytes 4096`. Optional CSV samples omit machine information.
- Inspect a synthetic X.509 certificate and separate issuer signature verification from validity dates with `uv run --offline --extra x509 python -m knoxbench demo x509`.
- Compare a detached Ed25519 signature with original and recomputed SHA-256 digests using `uv run --offline --extra signed-artifact python -m knoxbench demo signed-artifact`.
- See where SHA-256 padding adds a second block with `uv run --offline python -m knoxbench demo sha256-padding`. The [README guide](README.md#which-demo-should-i-run) now groups starting points by topic.
- Compare raw, DER/SPKI and PEM sizes and reload the same bundled Ed25519 public key with `uv run --offline --extra key-formats python -m knoxbench demo key-formats`.
- Inspect the ciphertext and tag offsets returned by AES-GCM and check how public metadata is authenticated with `uv run --offline --extra aead-layout python -m knoxbench demo aead-layout`.
- Watch hash batches and running median and MAD with `uv run --offline python -m knoxbench bench hash --live`. Redirected output uses bounded plain text. The final summary and CSV format are unchanged.
