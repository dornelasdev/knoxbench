"""One AES-GCM round trip and two independent authentication checks."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AesGcmDemoResult:
    nonce_size: int
    tag_size: int
    recovered: bool
    ciphertext_rejected: bool
    tag_rejected: bool

    @property
    def passed(self) -> bool:
        return (
            self.nonce_size == 12
            and self.tag_size == 16
            and self.recovered
            and self.ciphertext_rejected
            and self.tag_rejected
        )


def run_aes_gcm_demo() -> AesGcmDemoResult:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    source = b"Knoxbench demo"
    cipher = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = os.urandom(12)
    encrypted = cipher.encrypt(nonce, source, None)

    try:
        recovered = cipher.decrypt(nonce, encrypted, None) == source
    except InvalidTag:
        recovered = False

    def rejects_change(index: int) -> bool:
        changed = bytearray(encrypted)
        changed[index] ^= 1
        try:
            cipher.decrypt(nonce, bytes(changed), None)
        except InvalidTag:
            return True
        return False

    # AESGCM appends the authentication tag after the ciphertext.
    return AesGcmDemoResult(
        nonce_size=len(nonce),
        tag_size=len(encrypted) - len(source),
        recovered=recovered,
        ciphertext_rejected=rejects_change(0),
        tag_rejected=rejects_change(-1),
    )
