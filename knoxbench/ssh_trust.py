"""Three offline host-key checks against a fictional, read-only trust record."""

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .ssh_fingerprint import FIXTURE, ed25519_fingerprint, run_ssh_fingerprint_demo


CHANGED_FIXTURE = FIXTURE.with_name("synthetic_host_ed25519_changed.pub")


class Decision(Enum):
    MATCH = "Continue with the trusted key."
    UNKNOWN = "Pause. Require an independently verified reference."
    CHANGED = "Stop. Do not bypass the mismatch."


@dataclass(frozen=True)
class HostCheck:
    host: str
    trusted: Optional[str]
    presented: str

    @property
    def decision(self) -> Decision:
        if self.trusted is None:
            return Decision.UNKNOWN
        if self.trusted == self.presented:
            return Decision.MATCH
        return Decision.CHANGED


def run_ssh_trust_demo() -> tuple[HostCheck, ...]:
    # Pin the reference separately from the keys presented during the demo.
    references = {
        "build.invalid": "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8",
    }
    original = run_ssh_fingerprint_demo().fingerprint
    replacement = ed25519_fingerprint(CHANGED_FIXTURE.read_bytes()).fingerprint
    presentations = (
        ("build.invalid", original),
        ("new.invalid", original),
        ("build.invalid", replacement),
    )
    return tuple(
        HostCheck(host, references.get(host), key) for host, key in presentations
    )
