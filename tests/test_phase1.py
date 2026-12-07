import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from shadeguard.adapters import Gitleaks, Semgrep, Trivy
from shadeguard.cli import main
from shadeguard.runner import ScanError, run
from shadeguard.workspace import snapshot


class PhaseOneTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.source = self.work / "target"
        self.source.mkdir()

    def test_snapshot_excludes_links_and_special_files(self):
        outside = self.work / "outside"
        outside.write_text("outside")
        (self.source / "file.py").write_text("pass")
        (self.source / ".git").mkdir()
        (self.source / ".git" / "config").write_text("ignored")
        os.link(outside, self.source / "hardlink")
        (self.source / "symlink").symlink_to(outside)
        os.mkfifo(self.source / "pipe")
        staged = self.work / "staged"
        self.assertEqual(snapshot(self.source, staged), (1, 4))
        self.assertEqual([item.name for item in staged.iterdir()], ["file.py"])

    def test_snapshot_enforces_byte_limit(self):
        (self.source / "large").write_bytes(b"12345")
        with (
            patch("shadeguard.workspace.MAX_BYTES", 4),
            self.assertRaisesRegex(ScanError, "byte limit"),
        ):
            snapshot(self.source, self.work / "staged")

    def test_secret_metadata_drops_raw_fields(self):
        row = {
            "RuleID": "synthetic-test",
            "File": str(self.source / "config"),
            "StartLine": 4,
            "Secret": "test-only",
            "Match": "test-only",
            "Description": "test-only",
            "Fingerprint": "test-only",
        }
        result = Gitleaks().normalize([row], self.source)[0]
        self.assertEqual(result.path, "config")
        self.assertEqual(result.line, 4)
        self.assertNotIn("test-only", repr(result))

    def test_rejects_out_of_scope_path(self):
        with self.assertRaises(ValueError):
            Gitleaks().normalize(
                [
                    {
                        "RuleID": "synthetic-test",
                        "File": "../outside",
                        "StartLine": 1,
                    }
                ],
                self.source,
            )

    def test_semgrep_errors_fail_scan(self):
        with self.assertRaisesRegex(ScanError, "scan errors"):
            Semgrep().normalize(
                {"errors": [{"message": "private source"}], "results": []}, self.source
            )

    def test_trivy_maps_advisory_and_patch(self):
        report = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "TEST-123",
                            "Severity": "CRITICAL",
                            "PkgName": "sample",
                            "InstalledVersion": "1.0",
                            "FixedVersion": "1.1",
                        }
                    ],
                }
            ],
        }
        result = Trivy().normalize(report, self.source)[0]
        self.assertEqual(
            (result.category, result.severity, result.fixed_version),
            ("dependency", "CRITICAL", "1.1"),
        )
        self.assertEqual(Trivy().normalize({"SchemaVersion": 2}, self.source), [])

    def test_runner_limits_output_and_does_not_inherit_credentials(self):
        with patch.dict(os.environ, {"SHADEGUARD_TEST_TOKEN": "private"}):
            code = (
                "import os; print(os.environ.get('SHADEGUARD_TEST_TOKEN', 'missing'))"
            )
            result = run([sys.executable, "-c", code], self.work, 3, (0,))
        self.assertEqual(result.strip(), b"missing")
        with (
            patch("shadeguard.runner.MAX_REPORT", 16),
            self.assertRaisesRegex(ScanError, "size limit"),
        ):
            run([sys.executable, "-c", "print('x' * 1000)"], self.work, 3, (0,))

    def test_runner_times_out(self):
        with self.assertRaisesRegex(ScanError, "timed out"):
            run(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                self.work,
                1,
                (0,),
            )

    def test_cli_requires_authorization(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(["scan", str(self.source)])
        self.assertEqual(raised.exception.code, 2)

    def test_cli_missing_engine_cannot_pass(self):
        output = io.StringIO()
        with (
            patch("shadeguard.cli.shutil.which", return_value=None),
            redirect_stdout(output),
        ):
            result = main(
                ["scan", str(self.source), "--authorized", "--engine", "gitleaks"]
            )
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "failed")

    def test_cli_normalizes_report_and_enforces_gate(self):
        raw = b'[{"RuleID":"test-rule","File":"a.py","StartLine":1,"Secret":"fixture-value"}]'
        output = io.StringIO()
        with (
            patch("shadeguard.cli.shutil.which", return_value="/bin/tool"),
            patch("shadeguard.cli.run", return_value=raw),
            redirect_stdout(output),
        ):
            result = main(
                [
                    "scan",
                    str(self.source),
                    "--authorized",
                    "--engine",
                    "gitleaks",
                    "--fail-on",
                    "HIGH",
                ]
            )
        self.assertEqual(result, 1)
        self.assertNotIn("fixture-value", output.getvalue())
        self.assertEqual(
            json.loads(output.getvalue())["findings"][0]["category"], "secret"
        )


if __name__ == "__main__":
    unittest.main()
