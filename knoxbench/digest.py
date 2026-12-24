"""Stream a local file through SHA-256 or SHA3-256 using the standard library."""

import hashlib
from pathlib import Path


ALGORITHMS = {"sha256": hashlib.sha256, "sha3-256": hashlib.sha3_256}


def digest_file(path: Path, algorithm: str) -> str:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"unsupported digest algorithm: {algorithm}")
    if not path.is_file():
        raise ValueError(f"{path} must be an existing regular file")

    digest = ALGORITHMS[algorithm]()
    with path.open("rb") as source:
        while chunk := source.read(64 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    return digest_file(path, "sha256")
