"""Inspect a synthetic X.509 certificate at two fixed times, without a trust store."""

from dataclasses import dataclass
from datetime import datetime, timezone


CHECK_TIMES = (
    datetime(2030, 6, 1, tzinfo=timezone.utc),
    datetime(2031, 1, 1, tzinfo=timezone.utc),
)


@dataclass(frozen=True)
class CertificateDemo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    key_size: int
    signature_size: int
    signature_verified: bool

    def validity_at(self, instant: datetime) -> str:
        if instant < self.not_before:
            return "not yet valid"
        if instant > self.not_after:
            return "expired"
        return "within validity"


def _certificates():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509.oid import NameOID

    issuer_key = Ed25519PrivateKey.generate()
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Knoxbench Test CA")])
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Knoxbench Sample")])

    def issue(name, public_key, serial, *, ca):
        return (
            x509.CertificateBuilder()
            .issuer_name(issuer_name)
            .subject_name(name)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(datetime(2030, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2035 if ca else 2030, 12, 31, 23, 59, 59, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key, algorithm=None)
        )

    issuer = issue(issuer_name, issuer_key.public_key(), 1, ca=True)
    leaf = issue(subject, Ed25519PrivateKey.generate().public_key(), 2, ca=False)
    return issuer, leaf


def run_x509_demo() -> CertificateDemo:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.x509.oid import SignatureAlgorithmOID

    issuer, leaf = _certificates()
    key = leaf.public_key()
    if (
        not isinstance(key, Ed25519PublicKey)
        or leaf.signature_algorithm_oid != SignatureAlgorithmOID.ED25519
    ):
        raise ValueError("unexpected certificate algorithm")

    # This checks the direct issuer and signature only. Time is checked separately.
    try:
        leaf.verify_directly_issued_by(issuer)
        verified = True
    except (InvalidSignature, ValueError):
        verified = False

    return CertificateDemo(
        subject=leaf.subject.rfc4514_string(),
        issuer=leaf.issuer.rfc4514_string(),
        not_before=leaf.not_valid_before_utc,
        not_after=leaf.not_valid_after_utc,
        key_size=len(key.public_bytes_raw()),
        signature_size=len(leaf.signature),
        signature_verified=verified,
    )
