"""
Validates every runbook YAML against required structure.
Run with: python3 tests/test_playbook_schema.py
"""

import glob
import sys

try:
    import yaml
except ImportError:
    print("PyYAML required: pip install pyyaml --break-system-packages", file=sys.stderr)
    sys.exit(1)

REQUIRED_TOP_LEVEL = {"playbook_id", "name", "version", "owner", "steps"}
REQUIRED_STEP_FIELDS = {"id", "name", "type", "description"}
VALID_STEP_TYPES = {"manual", "automated"}


def validate_playbook(path: str) -> list:
    errors = []
    with open(path) as f:
        data = yaml.safe_load(f)

    missing_top = REQUIRED_TOP_LEVEL - data.keys()
    if missing_top:
        errors.append(f"{path}: missing top-level fields {missing_top}")

    steps = data.get("steps", [])
    if not steps:
        errors.append(f"{path}: no steps defined")

    seen_ids = set()
    for step in steps:
        missing = REQUIRED_STEP_FIELDS - step.keys()
        if missing:
            errors.append(f"{path}: step missing fields {missing} -> {step}")
            continue

        if step["type"] not in VALID_STEP_TYPES:
            errors.append(f"{path}: step {step['id']} has invalid type '{step['type']}'")

        if step["id"] in seen_ids:
            errors.append(f"{path}: duplicate step id {step['id']}")
        seen_ids.add(step["id"])

        if step["type"] == "automated" and "action" not in step:
            errors.append(f"{path}: automated step {step['id']} missing 'action' field")

    return errors


def main():
    all_errors = []
    playbooks = glob.glob("runbooks/*.yml")

    if not playbooks:
        print("No playbooks found under runbooks/", file=sys.stderr)
        sys.exit(1)

    for path in playbooks:
        errors = validate_playbook(path)
        if errors:
            all_errors.extend(errors)
        else:
            print(f"[PASS] {path}")

    if all_errors:
        print("\nValidation failures:")
        for e in all_errors:
            print(f"  [FAIL] {e}")
        sys.exit(1)

    print("\nAll playbooks valid.")


if __name__ == "__main__":
    main()
