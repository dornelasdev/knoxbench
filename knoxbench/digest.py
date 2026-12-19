"""Stream a local file through the standard library's SHA-256 implementation."""

import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"{path} must be an existing regular file")

    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(64 * 1024):
            digest.update(chunk)
    return digest.hexdigest()
