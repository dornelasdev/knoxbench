"""Show which public PBKDF2 inputs must be repeated to derive the same bytes."""

import hashlib
from dataclasses import dataclass
from hmac import compare_digest


@dataclass(frozen=True)
class Pbkdf2DemoResult:
    iterations: int
    salt_size: int
    key_size: int
    repeat_matches: bool
    changed_salt_differs: bool

    @property
    def passed(self) -> bool:
        return self.key_size == 32 and self.repeat_matches and self.changed_salt_differs


def run_pbkdf2_demo() -> Pbkdf2DemoResult:
    # All inputs are published examples. The count is for this demo only.
    example = b"Knoxbench public example"
    salt_a = b"knoxbench-salt-A"
    salt_b = b"knoxbench-salt-B"
    iterations = 100_000

    def derive(salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", example, salt, iterations, dklen=32)

    first = derive(salt_a)
    return Pbkdf2DemoResult(
        iterations=iterations,
        salt_size=len(salt_a),
        key_size=len(first),
        repeat_matches=compare_digest(first, derive(salt_a)),
        changed_salt_differs=not compare_digest(first, derive(salt_b)),
    )
