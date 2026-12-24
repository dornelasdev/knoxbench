"""AES-GCM authentication checks and a view of the library output layout."""

import os
from dataclasses import dataclass
from typing import Optional


MESSAGE = b"Knoxbench demo"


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


def _encrypt_example(aad: Optional[bytes]):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    cipher = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = os.urandom(12)
    return cipher, nonce, cipher.encrypt(nonce, MESSAGE, aad)


def _recovers(cipher, nonce: bytes, encrypted: bytes, aad: Optional[bytes]) -> bool:
    from cryptography.exceptions import InvalidTag

    try:
        return cipher.decrypt(nonce, encrypted, aad) == MESSAGE
    except InvalidTag:
        return False


def run_aes_gcm_demo() -> AesGcmDemoResult:
    from cryptography.exceptions import InvalidTag

    cipher, nonce, encrypted = _encrypt_example(None)
    recovered = _recovers(cipher, nonce, encrypted, None)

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
        tag_size=len(encrypted) - len(MESSAGE),
        recovered=recovered,
        ciphertext_rejected=rejects_change(0),
        tag_rejected=rejects_change(-1),
    )


@dataclass(frozen=True)
class AeadLayout:
    nonce_size: int
    aad_size: int
    plaintext_size: int
    ciphertext_size: int
    tag_size: int
    recovered: bool
    aad_rejected: bool

    @property
    def passed(self) -> bool:
        return (
            self.nonce_size == 12
            and self.aad_size > 0
            and self.ciphertext_size == self.plaintext_size
            and self.tag_size == 16
            and self.recovered
            and self.aad_rejected
        )


def run_aead_layout_demo() -> AeadLayout:
    from cryptography.exceptions import InvalidTag

    aad = b"record-1"
    cipher, nonce, encrypted = _encrypt_example(aad)
    # Inspect the AESGCM return value only. Decryption takes it intact.
    ciphertext, tag = encrypted[:-16], encrypted[-16:]
    recovered = _recovers(cipher, nonce, encrypted, aad)
    try:
        cipher.decrypt(nonce, encrypted, b"record-2")
    except InvalidTag:
        aad_rejected = True
    else:
        aad_rejected = False

    return AeadLayout(
        nonce_size=len(nonce),
        aad_size=len(aad),
        plaintext_size=len(MESSAGE),
        ciphertext_size=len(ciphertext),
        tag_size=len(tag),
        recovered=recovered,
        aad_rejected=aad_rejected,
    )
