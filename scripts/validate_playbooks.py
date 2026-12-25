#!/usr/bin/env python3
"""Validate playbook YAML files and the automation action registry."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK_SCHEMA = REPO_ROOT / "schemas" / "playbook.schema.json"
REGISTRY_SCHEMA = REPO_ROOT / "schemas" / "action-registry.schema.json"
ACTION_REGISTRY = REPO_ROOT / "automation" / "action_registry.yml"


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: UniqueKeyLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise ValueError(
                f"unhashable mapping key at line {key_node.start_mark.line + 1}"
            ) from exc
        if duplicate:
            raise ValueError(
                f"duplicate key {key!r} at line {key_node.start_mark.line + 1}"
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    "tag:yaml.org,2002:map", _construct_unique_mapping
)


class RegistryError(ValueError):
    """Raised when the action registry is invalid."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("\n".join(errors))


def _read_yaml(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return yaml.load(handle, Loader=UniqueKeyLoader)
    except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"{path}: invalid YAML: {exc}") from exc


def _read_json(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc


def _location(error: ValidationError) -> str:
    parts = list(error.absolute_path)
    if not parts:
        return "$"
    return "$" + "".join(
        f"[{part}]" if isinstance(part, int) else f".{part}" for part in parts
    )


def _schema_errors(data: Any, schema: dict[str, Any], source: Path) -> list[str]:
    validator = Draft202012Validator(schema)
    errors = sorted(
        validator.iter_errors(data),
        key=lambda error: (str(list(error.absolute_path)), error.message),
    )
    return [
        f"{source}: {_location(error)}: {error.message}" for error in errors
    ]


def load_action_registry(
    path: Path = ACTION_REGISTRY,
    schema_path: Path = REGISTRY_SCHEMA,
    repo_root: Path = REPO_ROOT,
) -> dict[str, dict[str, Any]]:
    """Load and fully validate an action registry, or raise RegistryError."""

    path = Path(path)
    schema_path = Path(schema_path)
    repo_root = Path(repo_root).resolve()
    try:
        data = _read_yaml(path)
        schema = _read_json(schema_path)
        Draft202012Validator.check_schema(schema)
    except (ValueError, SchemaError) as exc:
        raise RegistryError([str(exc)]) from exc

    errors = _schema_errors(data, schema, path)
    if errors:
        raise RegistryError(errors)

    actions = data["actions"]
    for name, action in actions.items():
        try:
            Draft202012Validator.check_schema(action["parameters"])
        except SchemaError as exc:
            errors.append(
                f"{path}: action {name!r} has an invalid parameters schema: "
                f"{exc.message}"
            )

        status = action["implementation_status"]
        execution = action["execution"]
        if execution == "local" and status == "external_configuration_required":
            errors.append(
                f"{path}: local action {name!r} cannot have status {status!r}"
            )
        if execution == "external" and status == "dry_run_only":
            errors.append(
                f"{path}: external action {name!r} cannot have status {status!r}"
            )

        if execution == "local":
            script_path = (repo_root / action["script"]).resolve()
            if not script_path.is_relative_to(repo_root):
                errors.append(
                    f"{path}: action {name!r} script escapes the repository"
                )
            elif not script_path.is_file():
                errors.append(
                    f"{path}: action {name!r} references missing script "
                    f"{action['script']!r}"
                )

    if errors:
        raise RegistryError(errors)
    return actions


def _validate_playbook(
    path: Path,
    actions: dict[str, dict[str, Any]] | None,
    schema: dict[str, Any] | None,
    repo_root: Path,
) -> tuple[list[str], Any]:
    path = Path(path)
    try:
        data = _read_yaml(path)
        if schema is None:
            schema = _read_json(PLAYBOOK_SCHEMA)
            Draft202012Validator.check_schema(schema)
    except (ValueError, SchemaError) as exc:
        return [str(exc)], None

    errors = _schema_errors(data, schema, path)
    if errors:
        return errors, data

    if actions is None:
        try:
            actions = load_action_registry(repo_root=repo_root)
        except RegistryError as exc:
            return exc.errors, data

    seen_step_ids: dict[int, Path] = {}
    for step in data["steps"]:
        step_id = step["id"]
        if step_id in seen_step_ids:
            errors.append(f"{path}: duplicate step id {step_id}")
        else:
            seen_step_ids[step_id] = path

        if step["type"] != "automated":
            continue

        action_name = step["action"]
        action = actions.get(action_name)
        if action is None:
            errors.append(
                f"{path}: step {step_id} references unregistered action "
                f"{action_name!r}"
            )
            continue

        parameter_errors = sorted(
            Draft202012Validator(action["parameters"]).iter_errors(
                step.get("params", {})
            ),
            key=lambda error: (str(list(error.absolute_path)), error.message),
        )
        for error in parameter_errors:
            errors.append(
                f"{path}: step {step_id} action {action_name!r} params "
                f"{_location(error)}: {error.message}"
            )

        if action.get("approval_required", False):
            if step.get("requires_approval") is not True:
                errors.append(
                    f"{path}: step {step_id} action {action_name!r} must set "
                    "requires_approval: true"
                )
            expected_role = action.get("approval_role")
            if expected_role and step.get("approval_role") != expected_role:
                errors.append(
                    f"{path}: step {step_id} action {action_name!r} must use "
                    f"approval_role: {expected_role}"
                )

    seen_techniques: set[str] = set()
    for technique in data["mitre_techniques"]:
        technique_id = technique["id"]
        if technique_id in seen_techniques:
            errors.append(f"{path}: duplicate MITRE technique {technique_id}")
        seen_techniques.add(technique_id)

    return errors, data


def validate_playbook(
    path: str | Path,
    actions: dict[str, dict[str, Any]] | None = None,
    schema: dict[str, Any] | None = None,
    repo_root: str | Path = REPO_ROOT,
) -> list[str]:
    """Return all validation errors for one playbook; an empty list means valid."""

    errors, _ = _validate_playbook(
        Path(path), actions, schema, Path(repo_root).resolve()
    )
    return errors


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runbooks-dir", type=Path, default=REPO_ROOT / "runbooks"
    )
    parser.add_argument("--registry", type=Path, default=ACTION_REGISTRY)
    parser.add_argument("--schema", type=Path, default=PLAYBOOK_SCHEMA)
    args = parser.parse_args(argv)

    try:
        schema = _read_json(args.schema)
        Draft202012Validator.check_schema(schema)
    except (ValueError, SchemaError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    try:
        actions = load_action_registry(args.registry)
    except RegistryError as exc:
        for error in exc.errors:
            print(f"[FAIL] {error}", file=sys.stderr)
        return 1

    paths = sorted(
        set(args.runbooks_dir.glob("*.yml"))
        | set(args.runbooks_dir.glob("*.yaml"))
    )
    if not paths:
        print(f"No playbooks found under {args.runbooks_dir}", file=sys.stderr)
        return 1

    results: list[tuple[Path, list[str]]] = []
    seen_playbook_ids: dict[str, Path] = {}
    for path in paths:
        errors, data = _validate_playbook(path, actions, schema, REPO_ROOT)
        if isinstance(data, dict) and isinstance(data.get("playbook_id"), str):
            playbook_id = data["playbook_id"]
            if playbook_id in seen_playbook_ids:
                errors.append(
                    f"{path}: duplicate playbook_id {playbook_id!r}; already "
                    f"used by {seen_playbook_ids[playbook_id]}"
                )
            else:
                seen_playbook_ids[playbook_id] = path
        results.append((path, errors))

    all_errors: list[str] = []
    for path, errors in results:
        if errors:
            all_errors.extend(errors)
        else:
            print(f"[PASS] {_display_path(path)}")

    if all_errors:
        print("\nValidation failures:", file=sys.stderr)
        for error in all_errors:
            print(f"  [FAIL] {error}", file=sys.stderr)
        return 1

    external_count = sum(
        action["implementation_status"] == "external_configuration_required"
        for action in actions.values()
    )
    print(
        f"\nAll {len(paths)} playbooks valid; {len(actions)} actions registered "
        f"({external_count} external integrations require configuration)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
