"""Show that ChaCha20-Poly1305 authenticates a public header along with a message."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ChaCha20DemoResult:
    nonce_size: int
    tag_size: int
    recovered: bool
    header_rejected: bool
    ciphertext_rejected: bool
    tag_rejected: bool

    @property
    def passed(self) -> bool:
        return (
            self.nonce_size == 12
            and self.tag_size == 16
            and self.recovered
            and self.header_rejected
            and self.ciphertext_rejected
            and self.tag_rejected
        )


def run_chacha20_demo() -> ChaCha20DemoResult:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    message = b"Knoxbench demo"
    header = b"record-1"
    cipher = ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
    nonce = os.urandom(12)
    sealed = cipher.encrypt(nonce, message, header)

    try:
        recovered = cipher.decrypt(nonce, sealed, header) == message
    except InvalidTag:
        recovered = False

    def rejected(data: bytes, associated_data: bytes) -> bool:
        try:
            cipher.decrypt(nonce, data, associated_data)
        except InvalidTag:
            return True
        return False

    # The library appends the tag, so change the first and last bytes separately.
    changed_body = bytes([sealed[0] ^ 1]) + sealed[1:]
    changed_tag = sealed[:-1] + bytes([sealed[-1] ^ 1])
    return ChaCha20DemoResult(
        nonce_size=len(nonce),
        tag_size=len(sealed) - len(message),
        recovered=recovered,
        header_rejected=rejected(sealed, b"record-2"),
        ciphertext_rejected=rejected(changed_body, header),
        tag_rejected=rejected(changed_tag, header),
    )
