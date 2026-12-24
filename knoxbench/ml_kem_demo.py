"""A local ML-KEM-768 encapsulation and decapsulation using FIPS 203 parameters."""

from dataclasses import dataclass
from hmac import compare_digest


@dataclass(frozen=True)
class MlKemDemoResult:
    public_key_size: int
    ciphertext_size: int
    shared_key_size: int
    keys_match: bool

    @property
    def passed(self) -> bool:
        return (
            self.public_key_size == 1184
            and self.ciphertext_size == 1088
            and self.shared_key_size == 32
            and self.keys_match
        )


def run_ml_kem_demo() -> MlKemDemoResult:
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
        MLKEM768PublicKey,
    )

    recipient = MLKEM768PrivateKey.generate()
    public_bytes = recipient.public_key().public_bytes_raw()

    # The sender receives only the public key. The recipient gets only the ciphertext.
    public = MLKEM768PublicKey.from_public_bytes(public_bytes)
    sender_key, ciphertext = public.encapsulate()
    recipient_key = recipient.decapsulate(ciphertext)
    return MlKemDemoResult(
        public_key_size=len(public_bytes),
        ciphertext_size=len(ciphertext),
        shared_key_size=len(sender_key),
        keys_match=compare_digest(sender_key, recipient_key),
    )
