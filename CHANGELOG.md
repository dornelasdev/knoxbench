# Changelog

## Unreleased

- Compute a file's SHA-256 with `uv run python -m knoxbench digest tests/fixtures/abc.txt`. Add `--verify HEX` to check a trusted digest.
- Run `uv run --extra ed25519 python -m knoxbench demo ed25519` to see an Ed25519 signature verify for the original message and fail after a one-byte change.
