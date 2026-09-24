[![IR Playbook CI](https://github.com/MusaWhiteHat/ir-playbooks-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/MusaWhiteHat/ir-playbooks-as-code/actions/workflows/ci.yml)
# Incident Response Playbooks-as-Code

Version-controlled SOC runbooks with tested automation, instead of static
documents that drift out of date.

## Structure
- `runbooks/` — structured YAML playbooks (steps, escalation criteria,
  MITRE ATT&CK mapping, required approvals)
- `scripts/` — automation actions a playbook step can invoke (containment,
  IOC blocking), always dry-run-safe by default
- `tests/` — schema validation for playbooks + dry-run tests for scripts
- `.github/workflows/ci.yml` — enforces schema validity, safe script
  behavior, and secret scanning on every change

## Why structured YAML instead of a Word doc / wiki page
- **Testable**: CI catches a malformed or incomplete playbook before an
  analyst hits it mid-incident at 2am
- **Diffable**: `git diff` on a playbook change shows exactly what step
  was added/changed, reviewable in a PR like code
- **SOAR-ready**: `type: automated` steps map directly to functions a
  SOAR platform (or a script like `block_ioc.py`) can execute
- **Auditable**: every automation run appends to `audit_log.jsonl` with
  operator, timestamp, and action — tied back to the commit that shipped
  that automation

## Safety model
- All automation scripts default to `--dry-run`
- `--live` requires explicit opt-in and, in this template, deliberately
  raises `NotImplementedError` until someone wires it to a real
  EDR/gateway/firewall API — a template should never silently gain the
  ability to take real action
- High-impact steps (e.g. mailbox purge) require `requires_approval: true`
  with a named approval role, enforced by whatever executes the playbook

## Workflow
1. Branch: `git checkout -b playbook/<name>` or `fix/<playbook-id>`
2. Edit/add a playbook YAML and, if needed, an automation script
3. Run `python3 tests/test_playbook_schema.py` locally
4. Push, open PR — CI validates schema, dry-runs scripts, scans for secrets
5. SOC lead reviews and approves (especially any new `automated` step)
6. Merge — protected `main`, no direct pushes
