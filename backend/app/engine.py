"""Scanner engine: load the snapshot, run every check, scan accounts concurrently."""

from __future__ import annotations

import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from .checks import CANNOT_SCAN, FAIL, PASS, REGISTRY, Check, Malformed, parse_ts

log = logging.getLogger("gauntlet.engine")

Finding = dict[str, Any]


def inventory_path() -> str:
    return os.environ.get("INVENTORY_PATH", "data/inventory.json")


def load_inventory(path: str | None = None) -> dict[str, Any]:
    with open(path or inventory_path(), encoding="utf-8") as f:
        inv = json.load(f)
    if not isinstance(inv, dict) or not isinstance(inv.get("accounts"), list):
        raise ValueError("inventory must be an object with an 'accounts' list")
    if not all(isinstance(a, dict) and "account_id" in a for a in inv["accounts"]):
        raise ValueError("every account must be an object with an 'account_id'")
    return inv


def snapshot_time(inv: dict[str, Any]) -> datetime:
    value = inv.get("snapshot_taken_at")
    if not isinstance(value, str):
        raise ValueError("inventory has no snapshot_taken_at")
    try:
        return parse_ts(value)
    except Malformed as e:
        raise ValueError(str(e)) from None


def score(passed: int, failed: int) -> float | None:
    """100 * PASS / (PASS + FAIL), one decimal, half up. None when nothing was scored."""
    if passed + failed == 0:
        return None
    value = Decimal(100 * passed) / Decimal(passed + failed)
    return float(value.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _finding(check: Check, account: dict[str, Any], status: str, details: str,
             resource_id: str | None, region: str | None) -> Finding:  # fmt: skip
    return {
        "check_id": check.id,
        "title": check.title,
        "provider": account["provider"],
        "account_id": str(account["account_id"]),
        "region": region,
        "resource_id": resource_id,
        "status": status,
        "severity": check.severity,
        "details": details,
    }


def evaluate(check: Check, account: dict[str, Any], resource: Any, now: datetime) -> Finding:
    """One resource -> one finding. Never raises."""
    rid = region = None
    if isinstance(resource, dict):
        rid = resource.get(check.id_field)
        rid = str(rid) if isinstance(rid, (str, int)) and not isinstance(rid, bool) else None
        region = resource.get("region") if isinstance(resource.get("region"), str) else None
    try:
        details = check.fn(resource, now)
    except Malformed as e:
        log.warning("%s: cannot scan %s in account %s: %s", check.id, rid, account["account_id"], e)
        return _finding(check, account, CANNOT_SCAN, f"Could not evaluate resource: {e}", rid, region)
    except Exception as e:  # a buggy check must not stop the scan
        log.exception("%s crashed on %s", check.id, rid)
        return _finding(check, account, CANNOT_SCAN, f"Unexpected error: {type(e).__name__}", rid, region)
    if details:
        return _finding(check, account, FAIL, details, rid, region)
    return _finding(check, account, PASS, "Resource meets the rule", rid, region)


def scan_account(account: dict[str, Any], now: datetime) -> list[Finding]:
    latency = account.get("simulated_latency_ms", 0)
    if isinstance(latency, (int, float)) and not isinstance(latency, bool) and latency > 0:
        time.sleep(latency / 1000)  # stands in for cloud API calls
    raw_errors, raw_resources = account.get("errors"), account.get("resources")
    errors: dict[str, Any] = raw_errors if isinstance(raw_errors, dict) else {}
    resources: dict[str, Any] = raw_resources if isinstance(raw_resources, dict) else {}
    findings: list[Finding] = []
    for check in REGISTRY.values():
        if check.provider != account.get("provider"):
            continue
        name = check.collection
        if name in errors:
            reason = f"Collection '{name}' could not be read: {errors[name]}"
            findings.append(_finding(check, account, CANNOT_SCAN, reason, None, None))
        elif name in resources:
            items = resources[name]
            if not isinstance(items, list):
                reason = f"Collection '{name}' is malformed: expected a list"
                log.warning("%s: %s in account %s", check.id, reason, account["account_id"])
                findings.append(_finding(check, account, CANNOT_SCAN, reason, None, None))
                continue
            findings += [evaluate(check, account, item, now) for item in items]
    return findings


def run_scan(path: str | None = None, account_ids: list[str] | None = None,
             workers: int | None = None) -> list[Finding]:  # fmt: skip
    inv = load_inventory(path)
    now = snapshot_time(inv)
    accounts = [a for a in inv["accounts"] if account_ids is None or str(a["account_id"]) in account_ids]
    if workers is None:
        try:
            workers = int(os.environ.get("SCAN_WORKERS", "4"))
        except ValueError:
            workers = 4
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(lambda a: scan_account(a, now), accounts))
    return [f for r in results for f in r]


__all__ = ["PASS", "FAIL", "CANNOT_SCAN", "run_scan", "scan_account", "score", "load_inventory"]
