from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.block_ioc as block_ioc  # noqa: E402


class BlockIocTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.temp_path = Path(self.temporary_directory.name)
        self.audit_log = self.temp_path / "audit" / "actions.jsonl"

    def read_records(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.audit_log.read_text(encoding="utf-8").splitlines()
        ]

    def test_dry_run_normalizes_and_audits_metadata(self) -> None:
        record = block_ioc.block_ioc(
            "domain",
            "Example.COM.",
            True,
            " analyst ",
            audit_log=self.audit_log,
            run_id="run-123",
            incident_id="INC-42",
            playbook_id="PB-001",
            step_id=4,
            commit_sha="abc123",
        )
        self.assertEqual(record["value"], "example.com")
        self.assertEqual(record["operator"], "analyst")
        self.assertEqual(record["status"], "simulated")
        self.assertEqual(record["run_id"], "run-123")
        self.assertEqual(record["incident_id"], "INC-42")
        self.assertEqual(record["playbook_id"], "PB-001")
        self.assertEqual(record["step_id"], 4)
        self.assertEqual(record["commit_sha"], "abc123")
        self.assertEqual(self.read_records(), [record])
        mode = stat.S_IMODE(self.audit_log.stat().st_mode)
        self.assertEqual(mode & 0o077, 0)

    def test_cli_defaults_to_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = block_ioc.main(
                [
                    "--type",
                    "ip",
                    "--value",
                    "2001:0db8::1",
                    "--operator",
                    "ci",
                    "--audit-log",
                    str(self.audit_log),
                    "--run-id",
                    "cli-run",
                ]
            )
        self.assertEqual(result, 0)
        record = self.read_records()[0]
        self.assertTrue(record["dry_run"])
        self.assertEqual(record["status"], "simulated")
        self.assertEqual(record["value"], "2001:db8::1")
        self.assertEqual(json.loads(stdout.getvalue())["run_id"], "cli-run")

    def test_live_failure_is_audited(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = block_ioc.main(
                [
                    "--type",
                    "domain",
                    "--value",
                    "example.invalid",
                    "--operator",
                    "ci",
                    "--live",
                    "--audit-log",
                    str(self.audit_log),
                ]
            )
        self.assertEqual(result, 1)
        self.assertIn("Live blocking not configured", stderr.getvalue())
        record = self.read_records()[0]
        self.assertFalse(record["dry_run"])
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["error"]["type"], "NotImplementedError")

    def test_invalid_iocs_are_rejected(self) -> None:
        invalid = [
            ("domain", "-bad.example"),
            ("domain", "bad_domain.example"),
            ("url", "file:///etc/passwd"),
            ("url", "https://user:password@example.com/"),
            ("url", "https://example.com/a path"),
            ("ip", "999.1.1.1"),
            ("file_hash", "not-a-hash"),
            ("file_hash", "abc123"),
            ("unsupported", "value"),
            ("domain", ""),
        ]
        for ioc_type, value in invalid:
            with self.subTest(ioc_type=ioc_type, value=value):
                self.assertFalse(block_ioc.validate_ioc(ioc_type, value))

    def test_valid_iocs_are_accepted_and_normalized(self) -> None:
        cases = [
            ("domain", "Example.COM", "example.com"),
            ("url", "https://example.com/path?q=1", "https://example.com/path?q=1"),
            ("ip", "2001:0db8::1", "2001:db8::1"),
            ("file_hash", "A" * 64, "a" * 64),
            ("file_hash", "b" * 32, "b" * 32),
        ]
        for ioc_type, value, expected in cases:
            with self.subTest(ioc_type=ioc_type):
                self.assertTrue(block_ioc.validate_ioc(ioc_type, value))
                self.assertEqual(
                    block_ioc.normalize_ioc(ioc_type, value), expected
                )

    def test_cli_rejects_conflicting_modes(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            block_ioc.main(
                [
                    "--type",
                    "domain",
                    "--value",
                    "example.invalid",
                    "--operator",
                    "ci",
                    "--dry-run",
                    "--live",
                    "--audit-log",
                    str(self.audit_log),
                ]
            )
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("not allowed with argument", stderr.getvalue())
        self.assertFalse(self.audit_log.exists())

    def test_invalid_direct_action_logs_failure(self) -> None:
        with self.assertRaises(ValueError):
            block_ioc.block_ioc(
                "ip",
                "999.1.1.1",
                True,
                "analyst",
                audit_log=self.audit_log,
            )
        record = self.read_records()[0]
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["error"]["type"], "ValueError")

    def test_blank_operator_is_rejected_and_audited(self) -> None:
        with self.assertRaises(ValueError):
            block_ioc.block_ioc(
                "domain",
                "example.invalid",
                True,
                "   ",
                audit_log=self.audit_log,
            )
        self.assertEqual(self.read_records()[0]["status"], "failed")

    def test_generated_run_ids_are_unique(self) -> None:
        for _ in range(2):
            block_ioc.block_ioc(
                "domain",
                "example.invalid",
                True,
                "analyst",
                audit_log=self.audit_log,
            )
        records = self.read_records()
        self.assertEqual(len(records), 2)
        self.assertNotEqual(records[0]["run_id"], records[1]["run_id"])

    def test_default_audit_path_is_absolute_and_stable(self) -> None:
        self.assertTrue(block_ioc.AUDIT_LOG.is_absolute())
        self.assertEqual(block_ioc.AUDIT_LOG.parent, REPO_ROOT)


if __name__ == "__main__":
    unittest.main()
