"""One ephemeral RSA key and two OAEP round trips (RFC 8017 section 7.1)."""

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
