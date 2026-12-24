"""Illustrate SHA-256 padding sizes for fixed messages. hashlib computes the digest."""

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class PaddingRow:
    label: str
    byte_count: int
    bit_count: int
    zero_bytes: int
    length_field: bytes
    blocks: int


def run_sha256_padding_demo() -> tuple[list[PaddingRow], str]:
    example = b"abc"
    rows = []
    for label, message in (("abc", example), ("a x 55", b"a" * 55), ("a x 56", b"a" * 56)):
        size = len(message)
        bits = size * 8
        length_field = bits.to_bytes(8, "big")
        # Count space for one 0x80 byte and the length. No padded data is hashed.
        required = size + 1 + len(length_field)
        zero_bytes = (-required) % 64
        blocks = (required + zero_bytes) // 64
        rows.append(PaddingRow(label, size, bits, zero_bytes, length_field, blocks))
    return rows, hashlib.sha256(example).hexdigest()
