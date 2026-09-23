#!/usr/bin/env python3
"""
block_ioc.py — Adds an indicator of compromise to configured blocklists.

Supports --dry-run so this can be safely tested in CI without ever
touching production security controls. Every real action is logged
with who ran it and when, for audit purposes.
"""

import argparse
import datetime
import json
import sys

SUPPORTED_TYPES = {"domain", "url", "file_hash", "ip"}
AUDIT_LOG = "audit_log.jsonl"


def validate_ioc(ioc_type: str, value: str) -> bool:
    if ioc_type not in SUPPORTED_TYPES:
        return False
    if not value or len(value.strip()) == 0:
        return False
    return True


def block_ioc(ioc_type: str, value: str, dry_run: bool, operator: str) -> dict:
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "operator": operator,
        "ioc_type": ioc_type,
        "value": value,
        "dry_run": dry_run,
        "status": "simulated" if dry_run else "blocked",
    }

    if not dry_run:
        # In production this would call the EDR / email gateway / firewall API.
        # Left unimplemented here deliberately — this is a template, not a
        # live integration, and should be wired to your actual vendor SDK.
        raise NotImplementedError(
            "Live blocking not configured. Wire this to your EDR/gateway API."
        )

    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(record) + "\n")

    return record


def main():
    parser = argparse.ArgumentParser(description="Block an IOC across security tooling")
    parser.add_argument("--type", required=True, choices=sorted(SUPPORTED_TYPES))
    parser.add_argument("--value", required=True)
    parser.add_argument("--operator", required=True, help="Analyst identifier for audit trail")
    parser.add_argument("--dry-run", action="store_true", default=True)
    parser.add_argument("--live", dest="dry_run", action="store_false")
    args = parser.parse_args()

    if not validate_ioc(args.type, args.value):
        print(f"Invalid IOC: type={args.type} value={args.value}", file=sys.stderr)
        sys.exit(1)

    result = block_ioc(args.type, args.value, args.dry_run, args.operator)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
