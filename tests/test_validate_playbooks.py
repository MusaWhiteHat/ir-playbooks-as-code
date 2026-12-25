from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.validate_playbooks import (  # noqa: E402
    ACTION_REGISTRY,
    PLAYBOOK_SCHEMA,
    RegistryError,
    load_action_registry,
    main,
    validate_playbook,
)


class PlaybookValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(PLAYBOOK_SCHEMA.read_text(encoding="utf-8"))
        cls.actions = load_action_registry()

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.temp_path = Path(self.temporary_directory.name)

    @staticmethod
    def valid_playbook() -> dict:
        return {
            "schema_version": 1,
            "playbook_id": "PB-999",
            "name": "Validation test",
            "version": "1.0.0",
            "owner": "SOC test",
            "severity_default": "medium",
            "mitre_techniques": [
                {"id": "T1566.001", "name": "Spearphishing Attachment"}
            ],
            "trigger": {
                "source": "test",
                "description": "A test trigger",
            },
            "steps": [
                {
                    "id": 1,
                    "name": "Review",
                    "type": "manual",
                    "description": "Review the test incident.",
                }
            ],
            "post_incident": ["Record lessons learned."],
        }

    def write_playbook(self, data: dict, name: str = "playbook.yml") -> Path:
        path = self.temp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
        )
        return path

    def validate(self, data: dict) -> list[str]:
        path = self.write_playbook(data)
        return validate_playbook(path, actions=self.actions, schema=self.schema)

    def test_repository_playbooks_are_valid(self) -> None:
        paths = sorted((REPO_ROOT / "runbooks").glob("*.yml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.name):
                self.assertEqual(
                    validate_playbook(
                        path, actions=self.actions, schema=self.schema
                    ),
                    [],
                )

    def test_valid_external_action_is_accepted(self) -> None:
        data = self.valid_playbook()
        data["steps"] = [
            {
                "id": 1,
                "name": "Query deliveries",
                "type": "automated",
                "action": "query_mail_gateway",
                "description": "Query the configured external gateway.",
                "params": {"lookback_hours": 72},
            }
        ]
        self.assertEqual(self.validate(data), [])

    def test_malformed_yaml_is_reported_without_crashing(self) -> None:
        path = self.temp_path / "broken.yml"
        path.write_text("steps: [\n", encoding="utf-8")
        errors = validate_playbook(
            path, actions=self.actions, schema=self.schema
        )
        self.assertTrue(errors)
        self.assertIn("invalid YAML", errors[0])

    def test_wrong_document_root_is_reported_without_crashing(self) -> None:
        path = self.temp_path / "list.yml"
        path.write_text("- one\n- two\n", encoding="utf-8")
        errors = validate_playbook(
            path, actions=self.actions, schema=self.schema
        )
        self.assertTrue(errors)
        self.assertIn("$", errors[0])

    def test_duplicate_yaml_key_is_rejected(self) -> None:
        path = self.temp_path / "duplicate-key.yml"
        path.write_text(
            "schema_version: 1\nschema_version: 1\n", encoding="utf-8"
        )
        errors = validate_playbook(
            path, actions=self.actions, schema=self.schema
        )
        self.assertTrue(errors)
        self.assertIn("duplicate key 'schema_version'", errors[0])

    def test_numeric_version_and_legacy_mitre_mapping_are_rejected(self) -> None:
        data = self.valid_playbook()
        data["version"] = 1.3
        data["mitre_techniques"] = ["T1566.001"]
        errors = self.validate(data)
        output = "\n".join(errors)
        self.assertIn("$.version", output)
        self.assertIn("$.mitre_techniques", output)

    def test_duplicate_step_ids_are_rejected(self) -> None:
        data = self.valid_playbook()
        second_step = copy.deepcopy(data["steps"][0])
        second_step["name"] = "Duplicate ID"
        data["steps"].append(second_step)
        errors = self.validate(data)
        self.assertIn("duplicate step id 1", "\n".join(errors))

    def test_duplicate_mitre_technique_ids_are_rejected(self) -> None:
        data = self.valid_playbook()
        data["mitre_techniques"].append(
            {"id": "T1566.001", "name": "Duplicate technique ID"}
        )
        errors = self.validate(data)
        self.assertIn("duplicate MITRE technique T1566.001", "\n".join(errors))

    def test_unknown_action_is_rejected(self) -> None:
        data = self.valid_playbook()
        data["steps"] = [
            {
                "id": 1,
                "name": "Unknown",
                "type": "automated",
                "action": "not_registered",
                "description": "Try to invoke an unknown action.",
            }
        ]
        errors = self.validate(data)
        self.assertIn("unregistered action 'not_registered'", "\n".join(errors))

    def test_action_params_are_validated(self) -> None:
        data = self.valid_playbook()
        data["steps"] = [
            {
                "id": 1,
                "name": "Query deliveries",
                "type": "automated",
                "action": "query_mail_gateway",
                "description": "Query with invalid parameters.",
                "params": {"lookback_hours": 0, "unexpected": True},
            }
        ]
        errors = self.validate(data)
        output = "\n".join(errors)
        self.assertIn("lookback_hours", output)
        self.assertIn("unexpected", output)
        self.assertGreaterEqual(len(errors), 2)

    def test_registry_approval_requirements_are_enforced(self) -> None:
        base_step = {
            "id": 1,
            "name": "Purge",
            "type": "automated",
            "action": "purge_email",
            "description": "Purge a test message.",
        }
        cases = [
            ({"requires_approval": False}, "must set requires_approval: true"),
            (
                {"requires_approval": True, "approval_role": "ir_lead"},
                "must use approval_role: soc_lead",
            ),
        ]
        for extra_fields, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                data = self.valid_playbook()
                data["steps"] = [{**base_step, **extra_fields}]
                errors = self.validate(data)
                self.assertIn(expected_error, "\n".join(errors))

    def test_approval_role_is_required_by_schema(self) -> None:
        data = self.valid_playbook()
        data["steps"] = [
            {
                "id": 1,
                "name": "Purge",
                "type": "automated",
                "action": "purge_email",
                "description": "Purge without an approval role.",
                "requires_approval": True,
            }
        ]
        errors = self.validate(data)
        self.assertIn("approval_role", "\n".join(errors))

    def test_cli_rejects_duplicate_playbook_ids(self) -> None:
        runbooks = self.temp_path / "runbooks"
        first = self.valid_playbook()
        second = copy.deepcopy(first)
        second["name"] = "Duplicate playbook ID"
        self.write_playbook(first, "runbooks/first.yml")
        self.write_playbook(second, "runbooks/second.yml")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main(
                [
                    "--runbooks-dir",
                    str(runbooks),
                    "--registry",
                    str(ACTION_REGISTRY),
                    "--schema",
                    str(PLAYBOOK_SCHEMA),
                ]
            )
        self.assertEqual(result, 1)
        self.assertIn("duplicate playbook_id 'PB-999'", stderr.getvalue())

    def test_registry_rejects_missing_local_script(self) -> None:
        registry = {
            "schema_version": 1,
            "actions": {
                "missing_script": {
                    "description": "Missing test script",
                    "execution": "local",
                    "script": "scripts/does_not_exist.py",
                    "implementation_status": "dry_run_only",
                    "parameters": {"type": "object"},
                }
            },
        }
        path = self.temp_path / "registry.yml"
        path.write_text(yaml.safe_dump(registry), encoding="utf-8")
        with self.assertRaises(RegistryError) as caught:
            load_action_registry(path)
        self.assertIn("missing script", str(caught.exception))

    def test_registry_rejects_invalid_parameter_schema(self) -> None:
        registry = {
            "schema_version": 1,
            "actions": {
                "bad_schema": {
                    "description": "Invalid parameter schema",
                    "execution": "local",
                    "script": "scripts/block_ioc.py",
                    "implementation_status": "dry_run_only",
                    "parameters": {"type": "not-a-json-schema-type"},
                }
            },
        }
        path = self.temp_path / "registry.yml"
        path.write_text(yaml.safe_dump(registry), encoding="utf-8")
        with self.assertRaises(RegistryError) as caught:
            load_action_registry(path)
        self.assertIn("invalid parameters schema", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
