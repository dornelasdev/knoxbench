"""Local X25519 agreement followed by HKDF-SHA256, without peer authentication."""

import os
from dataclasses import dataclass
from hmac import compare_digest


@dataclass(frozen=True)
class X25519DemoResult:
    key_size: int
    keys_match: bool


def run_x25519_demo() -> X25519DemoResult:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    alice = X25519PrivateKey.generate()
    bob = X25519PrivateKey.generate()
    salt = os.urandom(32)

    def derive(shared_secret: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"knoxbench/x25519/demo/v1",
        ).derive(shared_secret)

    alice_key = derive(alice.exchange(bob.public_key()))
    bob_key = derive(bob.exchange(alice.public_key()))
    return X25519DemoResult(
        key_size=len(alice_key),
        keys_match=compare_digest(alice_key, bob_key),
    )
