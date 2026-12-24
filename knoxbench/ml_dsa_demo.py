"""Verify a fixed public update using a fresh ML-DSA-65 signing key (FIPS 204)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class MlDsaDemoResult:
    public_key_size: int
    signature_size: int
    original_verified: bool
    altered_rejected: bool

    @property
    def passed(self) -> bool:
        return (
            self.public_key_size == 1952
            and self.signature_size == 3309
            and self.original_verified
            and self.altered_rejected
        )


def run_ml_dsa_demo() -> MlDsaDemoResult:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )

    message = b"Knoxbench update 1"
    signer = MLDSA65PrivateKey.generate()
    signature = signer.sign(message)
    public_bytes = signer.public_key().public_bytes_raw()

    verifier = MLDSA65PublicKey.from_public_bytes(public_bytes)

    def verifies(candidate: bytes) -> bool:
        try:
            verifier.verify(signature, candidate)
        except InvalidSignature:
            return False
        return True

    return MlDsaDemoResult(
        public_key_size=len(public_bytes),
        signature_size=len(signature),
        original_verified=verifies(message),
        altered_rejected=not verifies(b"Knoxbench update 2"),
    )
