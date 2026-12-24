import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from knoxbench.__main__ import show_signed_artifact_demo
from knoxbench.signed_artifact import SAMPLE, ArtifactCheck, run_signed_artifact_demo


requires_crypto = unittest.skipUnless(
    find_spec("cryptography") is not None, "optional cryptography package is absent"
)


def run_cli(*args, stdlib_only=False):
    flags = ["-E", "-S"] if stdlib_only else []
    return subprocess.run(
        [sys.executable, *flags, "-m", "knoxbench", "demo", "signed-artifact", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
    )


class SignedArtifactTests(unittest.TestCase):
    @requires_crypto
    def test_recomputed_digest_does_not_restore_signature(self):
        sample = SAMPLE.read_bytes()
        original, changed, updated_digest = run_signed_artifact_demo()
        self.assertEqual(original, ArtifactCheck(True, True))
        self.assertEqual(changed, ArtifactCheck(False, False))
        self.assertEqual(updated_digest, ArtifactCheck(True, False))
        self.assertEqual(SAMPLE.read_bytes(), sample)

    @requires_crypto
    def test_only_original_is_signed_and_unexpected_acceptance_fails(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519

        with patch.object(ed25519, "Ed25519PrivateKey") as keys:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(show_signed_artifact_demo(), 1)
        signer = keys.generate.return_value
        sample = SAMPLE.read_bytes()
        signer.sign.assert_called_once_with(sample)
        calls = signer.public_key.return_value.verify.call_args_list
        self.assertEqual([c.args[1] for c in calls], [sample, sample + b"!", sample + b"!"])
        self.assertTrue(all(c.args[0] is signer.sign.return_value for c in calls))

    @requires_crypto
    def test_fixture_error_returns_failure_without_output(self):
        out, err = io.StringIO(), io.StringIO()
        with patch("knoxbench.signed_artifact.SAMPLE") as sample:
            sample.read_bytes.side_effect = OSError("missing")
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(show_signed_artifact_demo(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("bundled sample", err.getvalue())

    @requires_crypto
    def test_cli_prints_only_summary(self):
        run = run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(
            run.stdout,
            "sample-artifact.txt  |  This demo assumes a trusted public key.\n"
            "Case                          SHA-256     Ed25519\n"
            "Original                      match       verified\n"
            "Changed copy                  mismatch    rejected\n"
            "Changed copy + new digest     match       rejected\n",
        )

    def test_missing_dependency(self):
        run = run_cli(stdlib_only=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("--extra signed-artifact", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_help_and_no_external_input(self):
        self.assertEqual(run_cli("--help", stdlib_only=True).returncode, 0)
        self.assertEqual(run_cli("other.txt", stdlib_only=True).returncode, 2)
