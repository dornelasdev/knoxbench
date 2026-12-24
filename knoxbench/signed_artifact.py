"""Check one bundled public artifact with a digest and a detached Ed25519 signature."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path


SAMPLE = Path(__file__).parent / "fixtures" / "sample-artifact.txt"


@dataclass(frozen=True)
class ArtifactCheck:
    digest_matches: bool
    signature_verified: bool


def run_signed_artifact_demo() -> tuple[ArtifactCheck, ArtifactCheck, ArtifactCheck]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    original = SAMPLE.read_bytes()
    reference = sha256(original).digest()
    signer = Ed25519PrivateKey.generate()
    signature = signer.sign(original)
    # This demo assumes the verifier already trusts this exact public key.
    trusted_key = signer.public_key()

    def check(content: bytes, expected_digest: bytes) -> ArtifactCheck:
        matches = sha256(content).digest() == expected_digest
        try:
            trusted_key.verify(signature, content)
        except InvalidSignature:
            return ArtifactCheck(matches, False)
        return ArtifactCheck(matches, True)

    changed = original + b"!"
    return (
        check(original, reference),
        check(changed, reference),
        check(changed, sha256(changed).digest()),
    )
