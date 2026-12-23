import json
from pathlib import Path
from typing import Any


def load_report(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def diff_web_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    old_headers = old.get("headers", {})
    new_headers = new.get("headers", {})
    header_changes = {}

    for key in sorted(set(old_headers) | set(new_headers)):
        before = bool(old_headers.get(key))
        after = bool(new_headers.get(key))
        if before != after:
            header_changes[key] = {"before": before, "after": after}

    old_tls = old.get("tls") or {}
    new_tls = new.get("tls") or {}

    return {
        "kind": "web",
        "status_change": {
            "before": old.get("status_code"),
            "after": new.get("status_code"),
        },
        "header_presence_changes": header_changes,
        "tls_protocol_change": {
            "before": old_tls.get("protocol"),
            "after": new_tls.get("protocol"),
        },
        "tls_days_remaining_change": {
            "before": old_tls.get("days_remaining"),
            "after": new_tls.get("days_remaining"),
        },
    }


def diff_dns_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    old_records = old.get("records", {})
    new_records = new.get("records", {})
    record_changes = {}

    for rtype in sorted(set(old_records) | set(new_records)):
        before = sorted(old_records.get(rtype, []))
        after = sorted(new_records.get(rtype, []))
        if before != after:
            record_changes[rtype] = {
                "added": sorted(set(after) - set(before)),
                "removed": sorted(set(before) - set(after)),
            }

    return {
        "kind": "dns",
        "record_changes": record_changes,
        "email_security_changes": {
            "old": old.get("email_security"),
            "new": new.get("email_security"),
        },
    }


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    if "headers" in old and "headers" in new:
        return diff_web_reports(old, new)
    if "records" in old and "records" in new:
        return diff_dns_reports(old, new)
    raise ValueError("Cannot diff incompatible or unrecognized report formats.")
