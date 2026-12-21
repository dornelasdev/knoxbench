"""Follow RFC 8032 test 1 from a fixed test seed to a public SSH fingerprint."""

from base64 import b64decode
from dataclasses import dataclass
from struct import unpack

from .ssh_fingerprint import FIXTURE, ed25519_fingerprint


@dataclass(frozen=True)
class PublicKeyDemo:
    raw: bytes
    blob: bytes
    fingerprint: str


def run_ssh_public_key_demo() -> PublicKeyDemo:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from .fixtures.rfc8032_test1 import PUBLIC_KEY, TEST_ONLY_SEED

    public = Ed25519PrivateKey.from_private_bytes(TEST_ONLY_SEED).public_key()
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if raw != PUBLIC_KEY:
        raise ValueError("derived public key differs from RFC 8032 test 1")

    line = public.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    # Compare the public fields, ignoring the synthetic host's comment.
    if line.split() != FIXTURE.read_bytes().split(maxsplit=2)[:2]:
        raise ValueError("derived public key differs from the SSH host fixture")

    blob = b64decode(line.split()[1], validate=True)
    # Each SSH string begins with a four-byte big-endian byte count.
    if len(blob) != 51 or unpack(">I11sI32s", blob) != (11, b"ssh-ed25519", 32, raw):
        raise ValueError("unexpected Ed25519 SSH blob layout")

    return PublicKeyDemo(raw, blob, ed25519_fingerprint(line).fingerprint)
