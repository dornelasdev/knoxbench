"""Illustrate key authorization and signature verification without an SSH session."""

from dataclasses import dataclass
from typing import Literal, Optional


@dataclass(frozen=True)
class KeyCheck:
    allowed: bool
    signature: Literal["absent", "verified", "rejected"]


@dataclass(frozen=True)
class ClientAuthDemo:
    public_key_size: int
    signature_size: int
    key_only: KeyCheck
    original: KeyCheck
    altered: KeyCheck
    wrong_key: KeyCheck
    other_signer: KeyCheck

    @property
    def passed(self) -> bool:
        return (
            self.public_key_size == 32
            and self.signature_size == 64
            and self.key_only == KeyCheck(True, "absent")
            and self.original == KeyCheck(True, "verified")
            and self.altered == KeyCheck(True, "rejected")
            and self.wrong_key == KeyCheck(False, "rejected")
            and self.other_signer == KeyCheck(False, "verified")
        )


def run_ssh_client_auth_demo() -> ClientAuthDemo:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    message = b"Knoxbench illustrative client proof"
    signer = Ed25519PrivateKey.generate()
    other_signer = Ed25519PrivateKey.generate()
    public = signer.public_key()
    other_public = other_signer.public_key()
    allowed_key = public.public_bytes_raw()
    signature = signer.sign(message)

    def check(key, data: bytes, proof: Optional[bytes]) -> KeyCheck:
        # Keep the two outcomes independent, even for the unlisted key.
        allowed = key.public_bytes_raw() == allowed_key
        if proof is None:
            return KeyCheck(allowed, "absent")
        try:
            key.verify(proof, data)
        except InvalidSignature:
            return KeyCheck(allowed, "rejected")
        return KeyCheck(allowed, "verified")

    return ClientAuthDemo(
        public_key_size=len(allowed_key),
        signature_size=len(signature),
        key_only=check(public, message, None),
        original=check(public, message, signature),
        altered=check(public, message + b"!", signature),
        wrong_key=check(other_public, message, signature),
        other_signer=check(other_public, message, other_signer.sign(message)),
    )
