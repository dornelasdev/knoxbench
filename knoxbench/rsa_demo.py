"""Separate ephemeral RSA keys for OAEP encryption and PSS signatures (RFC 8017)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RsaDemoResult:
    differ: bool
    sizes: tuple[int, int]
    recovered: bool


def run_rsa_demo(source: bytes = b"Knoxbench demo") -> RsaDemoResult:
    # Keep cryptography optional for the arithmetic commands and CLI help.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    first = public_key.encrypt(source, oaep)
    second = public_key.encrypt(source, oaep)
    recovered_first = private_key.decrypt(first, oaep)
    recovered_second = private_key.decrypt(second, oaep)
    return RsaDemoResult(
        differ=first != second,
        sizes=(len(first), len(second)),
        recovered=recovered_first == source == recovered_second,
    )


@dataclass(frozen=True)
class RsaPssDemoResult:
    signature_size: int
    original_verified: bool
    altered_rejected: bool

    @property
    def passed(self) -> bool:
        return self.signature_size == 256 and self.original_verified and self.altered_rejected


def run_rsa_pss_demo() -> RsaPssDemoResult:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    message = b"Knoxbench public example"
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = signer.public_key()
    digest = hashes.SHA256()
    pss = padding.PSS(mgf=padding.MGF1(digest), salt_length=padding.PSS.DIGEST_LENGTH)
    signature = signer.sign(message, pss, digest)

    def verifies(candidate: bytes) -> bool:
        try:
            public.verify(signature, candidate, pss, digest)
        except InvalidSignature:
            return False
        return True

    return RsaPssDemoResult(
        signature_size=len(signature),
        original_verified=verifies(message),
        altered_rejected=not verifies(message + b"!"),
    )
