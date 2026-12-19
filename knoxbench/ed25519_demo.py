"""Verify one Ed25519 signature against two synthetic messages."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Ed25519DemoResult:
    original_verified: bool
    modified_rejected: bool


def run_ed25519_demo() -> Ed25519DemoResult:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    message = b"Knoxbench demo"
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    signature = private_key.sign(message)

    def verifies(candidate: bytes) -> bool:
        try:
            public_key.verify(signature, candidate)
        except InvalidSignature:
            return False
        return True

    return Ed25519DemoResult(
        original_verified=verifies(message),
        modified_rejected=not verifies(message + b"!"),
    )
