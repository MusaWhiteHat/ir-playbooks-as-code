[![IR Playbook CI](https://github.com/MusaWhiteHat/ir-playbooks-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/MusaWhiteHat/ir-playbooks-as-code/actions/workflows/ci.yml)
# Incident Response Playbooks-as-Code

Version-controlled SOC runbooks with validated automation contracts, instead of
static documents that drift out of date. This repository is a safety-first
template: it does not include live EDR, mail-gateway, or firewall credentials.

## Structure

- `runbooks/` — structured YAML playbooks with steps, decision and rollback
  guidance, evidence requirements, escalation criteria, MITRE ATT&CK mappings,
  and required approvals
- `schemas/` — JSON Schemas for playbooks and the automation action registry
- `automation/action_registry.yml` — allowed actions, parameter contracts,
  runtime inputs, implementation status, and approval requirements
- `scripts/` — validation tooling and automation actions; local actions are
  dry-run-safe by default
- `tests/` — validator regression tests and automation unit/safety tests
- `requirements-dev.txt` — fully pinned validation and test dependencies
- `.github/workflows/ci.yml` — schema/registry validation, unit tests, dry-run
  safety checks, and secret scanning
- `.github/dependabot.yml` — weekly action and Python dependency updates

## Local setup and validation

Python 3.11 or newer is recommended. Use a virtual environment rather than
installing packages into the system Python:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --requirement requirements-dev.txt

python scripts/validate_playbooks.py
python -m unittest discover -s tests -p 'test_*.py' -v
```

The original validation entry point remains available:

```bash
python tests/test_playbook_schema.py
```

Validation covers:

- JSON Schema structure and field types, with unknown fields rejected
- Duplicate YAML keys, playbook IDs, step IDs, and MITRE technique IDs
- Semantic versions stored as strings, such as `version: "1.10.0"`
- Machine-readable MITRE mappings with both `id` and `name`
- Registered automated actions and JSON Schema validation of their `params`
- Required approval flags and roles declared by the action registry
- Local registry script existence and valid registry parameter schemas

Malformed YAML and incorrectly shaped documents produce validation errors
instead of tracebacks.

## Automation action registry

Every automated step must name an action in
`automation/action_registry.yml`. The registry distinguishes local template
code from external integrations:

| Action | Execution | Current status | Approval |
| --- | --- | --- | --- |
| `block_ioc` | Local `scripts/block_ioc.py` | `dry_run_only` | Not required by the registry |
| `isolate_host` | External EDR | `external_configuration_required` | Not required by the registry |
| `purge_email` | External mail gateway | `external_configuration_required` | `soc_lead` |
| `query_mail_gateway` | External mail gateway | `external_configuration_required` | Not required by the registry |

`params` are static values stored in the playbook and checked against the
action's JSON Schema. `runtime_inputs` are values an executor must supply during
an incident, such as a host ID, message ID, or indicator value. For `block_ioc`,
the executor selects one allowed `indicator_type` and supplies its
`indicator_value` for each script invocation.

**Registering an external action does not implement it.** External actions must
be configured, authorized, and tested in the target SOAR/EDR/mail-gateway
environment before operational use. Adding a local action also requires a
registry entry, an existing script, and safety tests.

## Runbook authoring

Playbooks use `schema_version: 1` and a quoted `major.minor.patch` version.
Steps can declare `decision_if`, `escalate_if`, `rollback_if`, `on_failure`,
`evidence`, and `completion_criteria` so responders have explicit operational
guidance rather than only a list of actions.

The phishing playbook includes credential reset, session/token revocation,
mailbox-rule response, and endpoint isolation guidance. The ransomware
playbook includes chain of custody, eradication, controlled restoration, and
post-recovery monitoring.

## Safety model

- All local automation defaults to `--dry-run`; `--dry-run` and `--live` are
  mutually exclusive.
- `--live` deliberately raises `NotImplementedError` before taking action until
  someone wires and reviews a real vendor integration.
- High-impact actions declare approval requirements in the registry. CI checks
  those declarations, but the incident executor **must also enforce approvals
  at runtime**.
- External actions remain unimplemented until their integrations are explicitly
  configured and tested.
- Validation and tests never require production credentials.

### Audit records

`block_ioc.py` writes UTF-8 JSON Lines audit records for simulated and failed
attempts. New audit files are created with mode `0600`; existing file
permissions are not changed. Writes use append mode and are flushed to disk.

The default destination is the repository-level `audit_log.jsonl`, independent
of the caller's working directory, and is ignored by Git. Use `--audit-log` to
select a protected operations-specific destination. Records include a generated
unique `run_id`, timestamp, operator, IOC, mode, status, and optional incident,
playbook, step, and commit metadata. `GITHUB_SHA` supplies the commit SHA in
CI unless `--commit-sha` is provided. Failures include a structured error type
and message; a successful live status must only be recorded after a future
integration actually succeeds.

Example dry run (the default mode):

```bash
python scripts/block_ioc.py \
  --type domain --value example.invalid \
  --operator analyst \
  --incident-id INC-123 \
  --playbook-id PB-001 --step-id 4 \
  --audit-log ./audit_log.jsonl
```

Audit logs can contain sensitive indicators, identifiers, and incident data.
Restrict access, define retention, and protect them according to SOC policy.

## CI and review workflow

CI runs on pushes, pull requests, and manual dispatches. Actions and Python
dependencies are pinned, the token defaults to read-only repository access,
and only the secret-scan job receives PR write permission for Gitleaks comments.
Dependabot checks for updates weekly.

1. Branch: `git checkout -b playbook/<name>` or `fix/<playbook-id>`
2. Edit or add a playbook and register any new automation action
3. Run the validator and complete unit-test command above
4. Push and open a PR; CI validates schemas, registry contracts, script safety,
   and secrets
5. SOC lead reviews and approves, especially for new or changed automated steps
6. Merge through protected `main`; do not push directly to `main`
