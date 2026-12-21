"""OpenSSH SHA-256 fingerprint of the bundled synthetic Ed25519 host key."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
from pathlib import Path


FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_host_ed25519.pub"


@dataclass(frozen=True)
class HostFingerprint:
    blob_size: int
    fingerprint: str


def ed25519_fingerprint(data: bytes) -> HostFingerprint:
    from cryptography.hazmat.primitives import hashes, serialization

    lines = data.splitlines()
    if len(lines) != 1:
        raise ValueError("expected one OpenSSH public key line")
    fields = lines[0].split(maxsplit=2)
    if len(fields) < 2:
        raise ValueError("missing public key data")
    if fields[0] != b"ssh-ed25519":
        raise ValueError("only ssh-ed25519 public keys are supported")

    # Count the binary SSH blob, excluding the text label and optional comment.
    try:
        blob = b64decode(fields[1], validate=True)
        key = serialization.load_ssh_public_key(lines[0])
    except ValueError as error:
        raise ValueError("malformed ssh-ed25519 public key") from error

    digest = serialization.ssh_key_fingerprint(key, hashes.SHA256())
    encoded = b64encode(digest).decode("ascii").rstrip("=")
    return HostFingerprint(blob_size=len(blob), fingerprint=f"SHA256:{encoded}")


def run_ssh_fingerprint_demo() -> HostFingerprint:
    return ed25519_fingerprint(FIXTURE.read_bytes())
