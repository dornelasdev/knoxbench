"""Round-trip the bundled Ed25519 public key through raw, DER and PEM forms."""

from base64 import b64decode
from dataclasses import dataclass

from .ssh_fingerprint import FIXTURE


@dataclass(frozen=True)
class PublicKeyForm:
    label: str
    size: int
    matches: bool


def run_key_formats_demo() -> tuple[PublicKeyForm, ...]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = serialization.load_ssh_public_key(FIXTURE.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("expected an Ed25519 public key")

    raw = key.public_bytes_raw()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    pem = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    # Strip the PUBLIC KEY delimiters and line breaks before decoding the body.
    body = b"".join(pem.splitlines()[1:-1])
    if b64decode(body, validate=True) != der:
        raise ValueError("PEM body differs from the DER representation")

    return (
        PublicKeyForm("Raw", len(raw), Ed25519PublicKey.from_public_bytes(raw) == key),
        PublicKeyForm("DER (SPKI)", len(der), serialization.load_der_public_key(der) == key),
        PublicKeyForm("PEM (SPKI)", len(pem), serialization.load_pem_public_key(pem) == key),
    )
