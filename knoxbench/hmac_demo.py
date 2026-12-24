"""Verify a fixed message with a temporary shared key using stdlib HMAC."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class HmacDemoResult:
    digest_size: int
    tag_size: int
    original_verified: bool
    altered_rejected: bool
    wrong_key_rejected: bool

    @property
    def passed(self) -> bool:
        return (
            self.digest_size == self.tag_size == 32
            and self.original_verified
            and self.altered_rejected
            and self.wrong_key_rejected
        )


def run_hmac_demo() -> HmacDemoResult:
    message = b"Knoxbench demo"
    key = secrets.token_bytes(32)
    tag = hmac.digest(key, message, "sha256")

    def verifies(candidate_key: bytes, candidate: bytes) -> bool:
        expected = hmac.digest(candidate_key, candidate, "sha256")
        return hmac.compare_digest(tag, expected)

    return HmacDemoResult(
        digest_size=hashlib.sha256(message).digest_size,
        tag_size=len(tag),
        original_verified=verifies(key, message),
        altered_rejected=not verifies(key, message + b"!"),
        wrong_key_rejected=not verifies(secrets.token_bytes(32), message),
    )
