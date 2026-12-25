#!/usr/bin/env python3
"""Safely simulate blocking an indicator and write an audit record.

Live blocking is deliberately unimplemented. Every attempted action writes a
simulated or failed audit record when the configured audit log is writable.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
import uuid

SUPPORTED_TYPES = {"domain", "url", "file_hash", "ip"}
REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT_LOG = REPO_ROOT / "audit_log.jsonl"
_HASH_LENGTHS = {32, 40, 64, 128}
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize_ioc(ioc_type: str, value: str) -> str:
    """Return a normalized IOC or raise ValueError for invalid input."""

    if ioc_type not in SUPPORTED_TYPES:
        raise ValueError(f"Unsupported IOC type: {ioc_type!r}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("IOC value must be a non-empty string")

    normalized = value.strip()
    if ioc_type == "domain":
        try:
            domain = normalized.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized domain name") from exc
        if not domain or len(domain) > 253:
            raise ValueError("Domain must contain 1-253 characters")
        labels = domain.split(".")
        if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError(f"Invalid domain: {value!r}")
        return domain

    if ioc_type == "ip":
        try:
            return str(ipaddress.ip_address(normalized))
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {value!r}") from exc

    if ioc_type == "file_hash":
        if len(normalized) not in _HASH_LENGTHS or not re.fullmatch(
            r"[0-9a-fA-F]+", normalized
        ):
            raise ValueError(
                "File hash must be hexadecimal MD5, SHA-1, SHA-256, or SHA-512"
            )
        return normalized.lower()

    if re.search(r"\s", normalized):
        raise ValueError("URL must not contain whitespace")
    try:
        parsed = urlsplit(normalized)
        # Accessing port validates malformed and out-of-range port values.
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {value!r}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must be an absolute HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        # Validate DNS hostnames using the same rules as domain indicators.
        normalize_ioc("domain", parsed.hostname)
    return normalized


def validate_ioc(ioc_type: str, value: str) -> bool:
    """Return whether an IOC is valid for its declared type."""

    try:
        normalize_ioc(ioc_type, value)
    except (TypeError, ValueError):
        return False
    return True


def append_audit_record(
    record: dict, audit_log: str | Path | None = None
) -> None:
    """Append one UTF-8 JSON record, creating a new log with mode 0600."""

    path = Path(audit_log) if audit_log is not None else Path(AUDIT_LOG)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def block_ioc(
    ioc_type: str,
    value: str,
    dry_run: bool,
    operator: str,
    *,
    audit_log: str | Path | None = None,
    run_id: str | None = None,
    incident_id: str | None = None,
    playbook_id: str | None = None,
    step_id: int | None = None,
    commit_sha: str | None = None,
) -> dict:
    """Simulate a block and audit the outcome; live mode always fails safely."""

    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "run_id": run_id or str(uuid.uuid4()),
        "incident_id": incident_id,
        "operator": operator,
        "playbook_id": playbook_id,
        "step_id": step_id,
        "commit_sha": commit_sha,
        "ioc_type": ioc_type,
        "value": value,
        "dry_run": dry_run,
        "status": "pending",
    }

    try:
        if not isinstance(operator, str) or not operator.strip():
            raise ValueError("Operator must be a non-empty string")
        record["operator"] = operator.strip()
        record["value"] = normalize_ioc(ioc_type, value)

        if not dry_run:
            # Wire a reviewed vendor integration here. Only after it succeeds
            # should the status become "blocked" and the success be appended.
            raise NotImplementedError(
                "Live blocking not configured. Wire this to your EDR/gateway API."
            )
        record["status"] = "simulated" if dry_run else "blocked"
    except Exception as exc:
        record["status"] = "failed"
        record["error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }
        append_audit_record(record, audit_log)
        raise

    append_audit_record(record, audit_log)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Block an IOC across security tooling")
    parser.add_argument("--type", required=True, choices=sorted(SUPPORTED_TYPES))
    parser.add_argument("--value", required=True)
    parser.add_argument("--operator", required=True, help="Analyst identifier for audit trail")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        default=True,
        help="Simulate only (the default)",
    )
    mode.add_argument(
        "--live",
        dest="dry_run",
        action="store_false",
        help="Request live blocking (blocked until an integration is configured)",
    )
    parser.add_argument("--audit-log", type=Path, help="Audit JSONL destination")
    parser.add_argument("--run-id", help="Unique execution ID (generated by default)")
    parser.add_argument("--incident-id", help="Related incident ticket ID")
    parser.add_argument("--playbook-id", help="Related playbook ID")
    parser.add_argument("--step-id", type=int, help="Related playbook step ID")
    parser.add_argument(
        "--commit-sha",
        help="Automation commit SHA (defaults to GITHUB_SHA when present)",
    )
    args = parser.parse_args(argv)

    try:
        result = block_ioc(
            args.type,
            args.value,
            args.dry_run,
            args.operator,
            audit_log=args.audit_log,
            run_id=args.run_id,
            incident_id=args.incident_id,
            playbook_id=args.playbook_id,
            step_id=args.step_id,
            commit_sha=args.commit_sha or os.environ.get("GITHUB_SHA"),
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
