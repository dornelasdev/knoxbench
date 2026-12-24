"""Local X25519 agreement followed by HKDF-SHA256, without peer authentication."""

import os
from dataclasses import dataclass
from hmac import compare_digest


@dataclass(frozen=True)
class X25519DemoResult:
    key_size: int
    keys_match: bool


def _exchange() -> tuple[bytes, bytes, bytes]:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    alice = X25519PrivateKey.generate()
    bob = X25519PrivateKey.generate()
    return alice.exchange(bob.public_key()), bob.exchange(alice.public_key()), os.urandom(32)


def _derive(shared_secret: bytes, salt: bytes, label: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=label
    ).derive(shared_secret)


def run_x25519_demo() -> X25519DemoResult:
    alice, bob, salt = _exchange()
    label = b"knoxbench/x25519/demo/v1"
    alice_key = _derive(alice, salt, label)
    bob_key = _derive(bob, salt, label)
    return X25519DemoResult(
        key_size=len(alice_key),
        keys_match=compare_digest(alice_key, bob_key),
    )


@dataclass(frozen=True)
class SessionKeysDemoResult:
    key_size: int
    forward_match: bool
    reverse_match: bool
    directions_differ: bool
    forward_recovered: bool
    reverse_recovered: bool

    @property
    def passed(self) -> bool:
        return (
            self.key_size == 32
            and self.forward_match
            and self.reverse_match
            and self.directions_differ
            and self.forward_recovered
            and self.reverse_recovered
        )


def run_ssh_session_keys_demo() -> SessionKeysDemoResult:
    """Illustrate directional keys locally, without SSH packet or KDF semantics."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    alice, bob, salt = _exchange()
    forward = b"knoxbench/session/A-to-B"
    reverse = b"knoxbench/session/B-to-A"
    a_send = _derive(alice, salt, forward)
    b_receive = _derive(bob, salt, forward)
    b_send = _derive(bob, salt, reverse)
    a_receive = _derive(alice, salt, reverse)

    def round_trip(send: bytes, receive: bytes, message: bytes) -> bool:
        nonce = os.urandom(12)
        sealed = AESGCM(send).encrypt(nonce, message, None)
        try:
            return AESGCM(receive).decrypt(nonce, sealed, None) == message
        except InvalidTag:
            return False

    return SessionKeysDemoResult(
        key_size=len(a_send),
        forward_match=compare_digest(a_send, b_receive),
        reverse_match=compare_digest(b_send, a_receive),
        directions_differ=not compare_digest(a_send, b_send),
        forward_recovered=round_trip(a_send, b_receive, b"Knoxbench request"),
        reverse_recovered=round_trip(b_send, a_receive, b"Knoxbench reply"),
    )
