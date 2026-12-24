"""Command-line entry point for Knoxbench."""

import argparse
import re
import sys
from contextlib import suppress
from pathlib import Path

from .aes_gcm_demo import run_aead_layout_demo, run_aes_gcm_demo
from .chacha20_demo import run_chacha20_demo
from .digest import ALGORITHMS, digest_file
from .ed25519_demo import run_ed25519_demo
from .hash_bench import DEFAULT_BYTES, MAX_BYTES, run_hash_benchmark
from .hmac_demo import run_hmac_demo
from .key_formats import run_key_formats_demo
from .ml_dsa_demo import run_ml_dsa_demo
from .ml_kem_demo import run_ml_kem_demo
from .pbkdf2_demo import run_pbkdf2_demo
from .pow_bench import WORKLOAD, run_benchmark
from .pow_trace import PowTrace, trace_pow
from .rsa_demo import run_rsa_demo, run_rsa_pss_demo
from .sha256_padding import run_sha256_padding_demo
from .signed_artifact import ArtifactCheck, run_signed_artifact_demo
from .ssh_client_auth import run_ssh_client_auth_demo
from .ssh_fingerprint import run_ssh_fingerprint_demo
from .ssh_public_key import run_ssh_public_key_demo
from .ssh_trust import Decision, run_ssh_trust_demo
from .x509_demo import CHECK_TIMES, run_x509_demo
from .x25519_demo import run_ssh_session_keys_demo, run_x25519_demo


def print_trace(base: int, exponent: int, modulus: int, trace: PowTrace) -> None:
    print(f"Reference trace for pow({base}, {exponent}, {modulus})")
    print("Left-to-right square-and-multiply. Python's internal steps may differ.")
    print(f"Exponent {exponent} = {exponent:#b} (bit 0 is rightmost)")
    print()

    first = f"bit[{exponent.bit_length() - 1}]=1" if exponent else "zero exp"
    print(f"{first}  start     {trace.start}")
    if trace.start != trace.initial_residue:
        print(f"          reduce    {trace.start} % {modulus} = {trace.initial_residue}")

    for step in trace.steps:
        bit = (exponent >> step.bit_index) & 1
        print(
            f"bit[{step.bit_index}]={bit}  {step.operation:8}  "
            f"{step.left} * {step.right} = {step.product}"
            f"  ->  {step.product} % {modulus} = {step.residue}"
        )

    print()
    print("Counts include each square, each extra multiply and each % shown.")
    print(f"Squarings: {trace.squarings}")
    print(f"Multiplications: {trace.multiplications}")
    print(f"Reductions: {trace.reductions}")
    print(f"Result: {trace.result}")


def show_rsa_demo() -> int:
    result = run_rsa_demo()
    first, second = result.sizes
    print(f"Ciphertexts differ: {'yes' if result.differ else 'no'}")
    print(f"Ciphertext sizes: {first} bytes, {second} bytes")
    print(f"Both recover the source: {'yes' if result.recovered else 'no'}")
    return 0 if result.differ and first == second == 256 and result.recovered else 1


def show_rsa_pss_demo() -> int:
    result = run_rsa_pss_demo()
    print(f"RSA-PSS signature: {result.signature_size} bytes")
    print(f"Original message verified: {'yes' if result.original_verified else 'no'}")
    print(f"Altered message rejected: {'yes' if result.altered_rejected else 'no'}")
    return 0 if result.passed else 1


def show_aes_gcm_demo() -> int:
    result = run_aes_gcm_demo()
    print(f"Nonce: {result.nonce_size} bytes  Tag: {result.tag_size} bytes")
    print(f"Round trip: {'yes' if result.recovered else 'no'}")
    print(f"Modified ciphertext rejected: {'yes' if result.ciphertext_rejected else 'no'}")
    print(f"Modified tag rejected: {'yes' if result.tag_rejected else 'no'}")
    return 0 if result.passed else 1


def show_aead_layout_demo() -> int:
    result = run_aead_layout_demo()
    split = result.ciphertext_size
    total = split + result.tag_size
    print(f"Nonce: {result.nonce_size} bytes (unique per key)")
    print(f"AAD: {result.aad_size} bytes (public, authenticated)")
    print(f"Plaintext: {result.plaintext_size} bytes")
    print(f"AESGCM.encrypt() returns {total} bytes")
    print(f"  [0:{split}] ciphertext ({split} bytes)")
    print(f"  [{split}:{total}] authentication tag ({result.tag_size} bytes)")
    print(f"Round trip: {'yes' if result.recovered else 'no'}")
    print(f"Changed AAD rejected: {'yes' if result.aad_rejected else 'no'}")
    return 0 if result.passed else 1


def show_chacha20_demo() -> int:
    result = run_chacha20_demo()
    print(f"Nonce: {result.nonce_size} bytes  Tag: {result.tag_size} bytes")
    print(f"Round trip: {'yes' if result.recovered else 'no'}")
    print(f"Modified public header rejected: {'yes' if result.header_rejected else 'no'}")
    print(f"Modified ciphertext rejected: {'yes' if result.ciphertext_rejected else 'no'}")
    print(f"Modified tag rejected: {'yes' if result.tag_rejected else 'no'}")
    return 0 if result.passed else 1


def show_hmac_demo() -> int:
    result = run_hmac_demo()
    print(f"SHA-256 digest: {result.digest_size} bytes (no key)")
    print(f"HMAC-SHA256 tag: {result.tag_size} bytes (shared key)")
    print(f"Original message verified: {'yes' if result.original_verified else 'no'}")
    print(f"Altered message rejected: {'yes' if result.altered_rejected else 'no'}")
    print(f"Different key rejected: {'yes' if result.wrong_key_rejected else 'no'}")
    return 0 if result.passed else 1


def show_pbkdf2_demo() -> int:
    result = run_pbkdf2_demo()
    print(f"PBKDF2-HMAC-SHA256: {result.iterations} iterations")
    print(f"Salt: {result.salt_size} bytes  Derived key: {result.key_size} bytes")
    print(f"Same inputs match: {'yes' if result.repeat_matches else 'no'}")
    print(f"Changing only the salt changes the key: {'yes' if result.changed_salt_differs else 'no'}")
    return 0 if result.passed else 1


def show_ed25519_demo() -> int:
    result = run_ed25519_demo()
    print(f"Original message verified: {'yes' if result.original_verified else 'no'}")
    print(f"Modified message rejected: {'yes' if result.modified_rejected else 'no'}")
    return 0 if result.original_verified and result.modified_rejected else 1


def show_x25519_demo() -> int:
    result = run_x25519_demo()
    print(f"HKDF-SHA256 key size: {result.key_size} bytes")
    print(f"Derived keys match: {'yes' if result.keys_match else 'no'}")
    print("Peer authentication: none")
    return 0 if result.key_size == 32 and result.keys_match else 1


def show_ml_kem_demo() -> int:
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        result = run_ml_kem_demo()
    except UnsupportedAlgorithm:
        print("ML-KEM-768 is unavailable in this cryptography backend.", file=sys.stderr)
        return 1

    print(f"ML-KEM-768 public key: {result.public_key_size} bytes")
    print(f"Encapsulation ciphertext: {result.ciphertext_size} bytes")
    print(f"Shared key: {result.shared_key_size} bytes")
    print(f"Shared keys match: {'yes' if result.keys_match else 'no'}")
    return 0 if result.passed else 1


def show_ml_dsa_demo() -> int:
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        result = run_ml_dsa_demo()
    except UnsupportedAlgorithm:
        print("ML-DSA-65 is unavailable in this cryptography backend.", file=sys.stderr)
        return 1

    print(f"ML-DSA-65 public key: {result.public_key_size} bytes")
    print(f"Signature: {result.signature_size} bytes")
    print(f"Original message verified: {'yes' if result.original_verified else 'no'}")
    print(f"Altered message rejected: {'yes' if result.altered_rejected else 'no'}")
    return 0 if result.passed else 1


def show_sha256_padding_demo() -> int:
    rows, digest = run_sha256_padding_demo()
    print("SHA-256 reference padding in 64-byte blocks. No hashlib internals traced.")
    print("Input    Bytes  Bits  Marker  Zero bytes  Length (hex, BE)  Blocks")
    for row in rows:
        print(
            f"{row.label:<8} {row.byte_count:>5}  {row.bit_count:>4}    0x80  "
            f"{row.zero_bytes:>10}  {row.length_field.hex()}  {row.blocks:>6}"
        )
    print(f'hashlib SHA-256("abc"): {digest}')
    return 0


def show_key_formats_demo() -> int:
    try:
        forms = run_key_formats_demo()
    except (OSError, ValueError):
        print("Could not check the bundled Ed25519 public key formats.", file=sys.stderr)
        return 1

    print("Ed25519      Bytes  Same key after reload")
    for form in forms:
        print(f"{form.label:<12} {form.size:>5}  {'yes' if form.matches else 'no'}")
    print("PEM Base64 decodes to the DER bytes. Base64 provides no encryption.")
    return 0 if all(form.matches for form in forms) else 1


def show_signed_artifact_demo() -> int:
    try:
        checks = run_signed_artifact_demo()
    except OSError:
        print("Cannot read the bundled sample artifact.", file=sys.stderr)
        return 1

    print("sample-artifact.txt  |  This demo assumes a trusted public key.")
    print(f"{'Case':<30}{'SHA-256':<12}Ed25519")
    labels = ("Original", "Changed copy", "Changed copy + new digest")
    for label, check in zip(labels, checks):
        digest = "match" if check.digest_matches else "mismatch"
        signature = "verified" if check.signature_verified else "rejected"
        print(f"{label:<30}{digest:<12}{signature}")
    expected = (
        ArtifactCheck(True, True),
        ArtifactCheck(False, False),
        ArtifactCheck(True, False),
    )
    return 0 if checks == expected else 1


def show_x509_demo() -> int:
    result = run_x509_demo()
    print(f"Subject: {result.subject}")
    print(f"Issuer: {result.issuer}")
    print(f"Subject key: Ed25519 ({result.key_size} bytes)")
    verified = "yes" if result.signature_verified else "no"
    print(f"Issuer signature: Ed25519 ({result.signature_size} bytes)  Verified: {verified}")
    print(f"Validity (UTC): {result.not_before.date()} through {result.not_after.date()}")
    states = [result.validity_at(instant) for instant in CHECK_TIMES]
    for instant, state in zip(CHECK_TIMES, states):
        print(f"{instant.date()}: {state}")
    print("Chain trust not evaluated.")
    return 0 if result.signature_verified and states == ["within validity", "expired"] else 1


def show_ssh_fingerprint_demo() -> int:
    try:
        result = run_ssh_fingerprint_demo()
    except (OSError, ValueError) as error:
        print(f"SSH fixture error: {error}", file=sys.stderr)
        return 1

    print("Synthetic host key: ssh-ed25519")
    print(f"SSH public key blob: {result.blob_size} bytes")
    print(f"Fingerprint: {result.fingerprint}")
    print("Compare the fingerprint with a trusted reference.")
    return 0


def show_ssh_public_key_demo() -> int:
    try:
        result = run_ssh_public_key_demo()
    except (OSError, ValueError) as error:
        print(f"SSH fixture error: {error}", file=sys.stderr)
        return 1

    blob = result.blob
    print("RFC 8032 test 1 (test only): 32-byte seed -> Ed25519 via cryptography")
    print(f"Raw public key ({len(result.raw)} bytes): {result.raw.hex()}")
    print(f"OpenSSH blob ({len(blob)} bytes, lengths in hex):")
    print(
        f"  {blob[:4].hex()} | {blob[4:15].decode('ascii')} | "
        f"{blob[15:19].hex()} | raw public key [19:51]"
    )
    print("Checks: RFC public key and bundled SSH host key match")
    print(f"Fingerprint: {result.fingerprint}")
    return 0


def show_ssh_trust_demo() -> int:
    try:
        checks = run_ssh_trust_demo()
    except (OSError, ValueError) as error:
        print(f"SSH fixture error: {error}", file=sys.stderr)
        return 1

    expected = (Decision.MATCH, Decision.UNKNOWN, Decision.CHANGED)
    if tuple(check.decision for check in checks) != expected:
        print("SSH fixtures did not produce the expected decisions.", file=sys.stderr)
        return 1

    for check in checks:
        print(f"{check.decision.name:<7}  {check.host:<13}  {check.decision.value}")
        print(f"  Trusted:   {check.trusted or '(none)'}")
        print(f"  Presented: {check.presented}")
    return 0


def show_ssh_client_auth_demo() -> int:
    result = run_ssh_client_auth_demo()
    print("Offline Ed25519 illustration. No SSH handshake or login.")
    print(
        f"Raw public key: {result.public_key_size} bytes  "
        f"Signature: {result.signature_size} bytes"
    )
    print(f"{'Case':<21}{'Key allowed':<14}Signature")
    for label, check in (
        ("Public key only", result.key_only),
        ("Original message", result.original),
        ("Altered message", result.altered),
        ("Wrong public key", result.wrong_key),
        ("Other key signs", result.other_signer),
    ):
        allowed = "yes" if check.allowed else "no"
        print(f"{label:<21}{allowed:<14}{check.signature}")
    print("An allowed public key alone cannot prove possession.")
    return 0 if result.passed else 1


def show_ssh_session_keys_demo() -> int:
    result = run_ssh_session_keys_demo()
    print(f"Key size per direction: {result.key_size} bytes")
    for label, ok in (
        ("A send matches B receive", result.forward_match),
        ("B send matches A receive", result.reverse_match),
        ("Directions use different keys", result.directions_differ),
        ("A -> B authenticated round trip", result.forward_recovered),
        ("B -> A authenticated round trip", result.reverse_recovered),
    ):
        print(f"{label}: {'yes' if ok else 'no'}")
    return 0 if result.passed else 1


def digest_hex(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected 64 hexadecimal digits")
    return value.lower()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m knoxbench",
        description="Offline experiments with public toy inputs.",
        epilog="Try 'python3 -m knoxbench trace' or 'python3 -m knoxbench bench'.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    power = commands.add_parser(
        "trace",
        help=f"show the arithmetic steps for pow{WORKLOAD}",
        usage="%(prog)s [-h] [base exponent modulus]",
        description=f"Trace pow{WORKLOAD} by default, or supply all three integers.",
        epilog="The longer form 'trace pow base exponent modulus' also works.",
    )
    power.add_argument("base", type=int)
    power.add_argument("exponent", type=int, help="nonnegative integer")
    power.add_argument("modulus", type=int, help="positive integer")

    bench = commands.add_parser(
        "bench",
        help="time built-in pow or hash a synthetic payload",
        description=f"Time pow{WORKLOAD} by default, or use 'bench hash' for SHA-256 and SHA3-256.",
        epilog="Try 'python3 -m knoxbench bench hash --bytes 4096'.",
    )
    bench.add_argument("workload", nargs="?", choices=("pow", "hash"), default="pow")
    bench.add_argument(
        "--live", action="store_true",
        help="hash only: observe batch progress and running median/MAD. Omit for comparisons.",
    )
    bench.add_argument(
        "--bytes", dest="byte_count", type=int, metavar="N",
        help=f"hash only: payload size from 0 to {MAX_BYTES} bytes (default {DEFAULT_BYTES})",
    )
    bench.add_argument(
        "-r", "--repeat", type=int, default=20, help="batches (default 20)"
    )
    bench.add_argument(
        "-b", "--batch-size", type=int, default=1000, help="calls per batch (default 1000)"
    )
    bench.add_argument(
        "-o", "--csv", type=Path, metavar="FILE", help="save a new CSV file"
    )

    digest = commands.add_parser(
        "digest",
        help="compute or verify a file's SHA-256 or SHA3-256 digest",
        description="Read a local file in chunks. Verification needs a trusted digest.",
    )
    digest.add_argument("file", type=Path, help="path to a regular file")
    digest.add_argument(
        "--algorithm", choices=ALGORITHMS, default="sha256",
        help="digest algorithm (default sha256)",
    )
    digest.add_argument("--verify", type=digest_hex, metavar="HEX", help="expected digest")

    demo = commands.add_parser("demo", help="run a demonstration or use demo list to browse by purpose")
    demos = demo.add_subparsers(dest="demo", required=True)
    catalog: dict[str, list[str]] = {}

    def add_demo(name: str, purpose: str, *, stdlib: bool = False, **options):
        extra = "" if stdlib else f" --extra {name}"
        command = f"uv run --offline{extra} python -m knoxbench demo {name}"
        catalog.setdefault(purpose, []).append(command)
        return demos.add_parser(name, **options)

    def show_list() -> int:
        for purpose, entries in catalog.items():
            print(purpose)
            for entry in entries:
                print(f"  {entry}")
        return 0

    demos.add_parser("list", help="list runnable offline demos by purpose").set_defaults(
        show=show_list
    )
    add_demo(
        "sha256-padding", "Bytes and formats", stdlib=True,
        help="see when SHA-256 padding needs a second block",
        description="Show reference padding sizes for fixed inputs. hashlib computes the digest.",
    ).set_defaults(show=show_sha256_padding_demo, algorithm="SHA-256 padding")
    add_demo(
        "key-formats", "Bytes and formats",
        help="compare raw, DER and PEM encodings of one public Ed25519 key",
        description="Reload only the bundled synthetic public key. Requires cryptography.",
    ).set_defaults(show=show_key_formats_demo, algorithm="Ed25519 public key")
    add_demo(
        "aead-layout", "Bytes and formats",
        help="inspect AES-GCM inputs and the ciphertext and tag offsets",
        description="Use fresh in-memory AES-GCM inputs and public metadata. Requires cryptography.",
    ).set_defaults(show=show_aead_layout_demo, algorithm="AES-GCM layout")
    add_demo(
        "rsa", "Encryption",
        help="encrypt and decrypt one fixed message twice with RSA-OAEP",
        description="Use a fresh RSA-2048 key and OAEP with SHA-256. Requires cryptography.",
    ).set_defaults(show=show_rsa_demo, algorithm="RSA-OAEP")
    add_demo(
        "rsa-pss", "Signatures and message authentication",
        help="verify an RSA-PSS signature before and after a message change",
        description="Sign a fixed message with RSA-2048, PSS and SHA-256. Requires cryptography.",
    ).set_defaults(show=show_rsa_pss_demo, algorithm="RSA-PSS")
    add_demo(
        "aes-gcm", "Encryption",
        help="check an AES-GCM round trip and rejection of modified data",
        description="Use a fresh AES-256 key and a 12-byte nonce. Requires cryptography.",
    ).set_defaults(show=show_aes_gcm_demo, algorithm="AES-GCM")
    add_demo(
        "chacha20-poly1305", "Encryption",
        help="authenticate a public header and an encrypted message with ChaCha20-Poly1305",
        description="Use a fresh key and nonce with synthetic data. Requires cryptography.",
    ).set_defaults(show=show_chacha20_demo, algorithm="ChaCha20-Poly1305")
    add_demo(
        "hmac-sha256", "Signatures and message authentication", stdlib=True,
        help="check a shared-key tag against a message and a changed copy",
        description="Use a temporary HMAC key and a fixed message with the standard library.",
    ).set_defaults(show=show_hmac_demo, algorithm="HMAC-SHA256")
    add_demo(
        "pbkdf2", "Key derivation and agreement", stdlib=True,
        help="see how a public salt affects PBKDF2-HMAC-SHA256",
        description="Derive keys from fixed public examples with the standard library.",
    ).set_defaults(show=show_pbkdf2_demo, algorithm="PBKDF2-HMAC-SHA256")
    add_demo(
        "ed25519", "Signatures and message authentication",
        help="verify a signature against the original and a modified message",
        description="Sign a fixed message with a fresh Ed25519 key. Requires cryptography.",
    ).set_defaults(show=show_ed25519_demo, algorithm="Ed25519")
    add_demo(
        "x25519", "Key derivation and agreement",
        help="compare two locally derived keys using X25519 and HKDF",
        description="Derive matching keys without peer authentication. Requires cryptography.",
    ).set_defaults(show=show_x25519_demo, algorithm="X25519")
    add_demo(
        "ml-kem", "Key derivation and agreement",
        help="establish a shared key with ML-KEM-768 offline",
        description="Check local encapsulation and decapsulation. Requires cryptography.",
    ).set_defaults(show=show_ml_kem_demo, algorithm="ML-KEM-768")
    add_demo(
        "ml-dsa", "Signatures and message authentication",
        help="verify a public update with ML-DSA-65 before and after a one-byte change",
        description="Use a fresh signing key and a fixed public message. Requires cryptography.",
    ).set_defaults(show=show_ml_dsa_demo, algorithm="ML-DSA-65")
    add_demo(
        "signed-artifact", "Signatures and message authentication",
        help="compare a digest and a detached signature on a bundled artifact",
        description="Use a synthetic signer and in-memory copies only. Requires cryptography.",
    ).set_defaults(show=show_signed_artifact_demo, algorithm="Signed artifact")
    add_demo(
        "x509", "Certificates and trust",
        help="inspect a synthetic certificate and check signature and dates separately",
        description="Use a local test issuer and fixed UTC dates. Requires cryptography.",
    ).set_defaults(show=show_x509_demo, algorithm="X.509 certificate")
    add_demo(
        "ssh-fingerprint", "SSH identity and session concepts",
        help="show the OpenSSH SHA-256 fingerprint of a synthetic host key",
        description="Read only the bundled Ed25519 public key offline. Requires cryptography.",
    ).set_defaults(show=show_ssh_fingerprint_demo, algorithm="SSH fingerprint")
    add_demo(
        "ssh-trust", "SSH identity and session concepts",
        help="compare matching, unknown and changed SSH host keys offline",
        description="Check fictional hosts against bundled public keys. Requires cryptography.",
    ).set_defaults(show=show_ssh_trust_demo, algorithm="SSH host trust")
    add_demo(
        "ssh-public-key", "SSH identity and session concepts",
        help="follow an RFC test seed to an Ed25519 SSH public key and fingerprint",
        description="Use only RFC 8032 test 1 offline. Requires cryptography.",
    ).set_defaults(show=show_ssh_public_key_demo, algorithm="SSH public key")
    add_demo(
        "ssh-client-auth", "SSH identity and session concepts",
        help="distinguish an allowed public key from proof of possession",
        description=(
            "Offline Ed25519 illustration only. No SSH handshake or login. "
            "Requires cryptography."
        ),
    ).set_defaults(show=show_ssh_client_auth_demo, algorithm="SSH client proof")
    add_demo(
        "ssh-session-keys", "SSH identity and session concepts",
        help="check separate send and receive keys in an offline example",
        description=(
            "Illustrate directional keys with X25519, HKDF and AES-GCM. "
            "No SSH handshake or SSH KDF. Requires cryptography."
        ),
    ).set_defaults(show=show_ssh_session_keys_demo, algorithm="Session key")

    # Expand the trace example and accept the legacy trace pow prefix.
    argv = sys.argv[1:]
    if argv == ["trace"]:
        argv.extend(map(str, WORKLOAD))
    elif argv[:2] == ["trace", "pow"]:
        del argv[1]
    args = parser.parse_args(argv)

    if args.command == "digest":
        try:
            actual = digest_file(args.file, args.algorithm)
        except (OSError, ValueError) as error:
            digest.error(str(error))

        if args.verify is None:
            print(actual)
            return 0
        matches = actual == args.verify
        name = "SHA-256" if args.algorithm == "sha256" else "SHA3-256"
        print(f"{name} {'match' if matches else 'mismatch'}")
        return 0 if matches else 1

    if args.command == "demo":
        try:
            return args.show()
        except ImportError:
            print(
                f"demo {args.demo} requires Python 3.9.2+ and the optional cryptography package.\n"
                f"Try 'uv run --extra {args.demo} python -m knoxbench demo {args.demo}'.",
                file=sys.stderr,
            )
            return 1
        except ValueError:
            print(f"{args.algorithm} round trip failed.", file=sys.stderr)
            return 1

    if args.command == "bench":
        try:
            if args.workload == "hash":
                size = DEFAULT_BYTES if args.byte_count is None else args.byte_count
                run_hash_benchmark(args.repeat, args.batch_size, size, args.csv, live=args.live)
            else:
                if args.live:
                    bench.error("--live is only available for bench hash")
                if args.byte_count is not None:
                    bench.error("--bytes is only available for bench hash")
                run_benchmark(args.repeat, args.batch_size, args.csv)
        except KeyboardInterrupt:
            if not args.live:
                raise
            print("Hash benchmark interrupted.", file=sys.stderr)
            return 130
        except FileExistsError:
            bench.error(f"{args.csv} already exists. Choose a new --csv path.")
        except (ValueError, OSError) as error:
            if args.live and isinstance(error, BrokenPipeError):
                # Stop a second flush to a closed pipe during interpreter shutdown.
                with suppress(BrokenPipeError):
                    sys.stdout.close()
                return 1
            bench.error(str(error))
        except RuntimeError as error:
            print(f"Check failed: {error}", file=sys.stderr)
            return 1
        return 0

    try:
        trace = trace_pow(args.base, args.exponent, args.modulus)
        print_trace(args.base, args.exponent, args.modulus, trace)
    except ValueError as error:
        power.error(str(error))

    expected = pow(args.base, args.exponent, args.modulus)
    if trace.result != expected:
        print(f"Check failed: Python pow returned {expected}", file=sys.stderr)
        return 1
    print(f"Check: matches Python pow ({expected})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
