"""The check catalog.

A check is one function registered with @check(...). The function receives one
resource (untrusted JSON) and the snapshot time, and returns:
  * None            -> PASS
  * a string        -> FAIL, the string is the finding's details
  * raises Malformed -> CANNOT_SCAN, the message is the reason
Adding a check = writing one decorated function here; nothing else changes.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

PASS, FAIL, CANNOT_SCAN = "PASS", "FAIL", "CANNOT_SCAN"
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class Malformed(Exception):
    """The resource's data can't be evaluated."""


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str
    provider: str
    collection: str
    id_field: str
    fn: Callable[[Any, datetime], str | None]


REGISTRY: dict[str, Check] = {}


def check(
    id: str, title: str, severity: str, provider: str, collection: str, id_field: str
) -> Callable[[Callable[[Any, datetime], str | None]], Callable[[Any, datetime], str | None]]:
    def register(fn: Callable[[Any, datetime], str | None]) -> Callable[[Any, datetime], str | None]:
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        if severity not in SEVERITY_ORDER:
            raise ValueError(f"bad severity {severity}")
        REGISTRY[id] = Check(id, title, severity, provider, collection, id_field, fn)
        return fn

    return register


# ---------------------------------------------------------------- helpers


def q(value: Any) -> str:
    """Untrusted value -> short printable string for use in details."""
    s = str(value)
    return s if len(s) <= 80 else s[:77] + "..."


def field(obj: Any, key: str, *types: type) -> Any:
    """Required field of the given type(s); bool is never accepted as int."""
    if not isinstance(obj, dict):
        raise Malformed("record is not an object")
    if key not in obj:
        raise Malformed(f"missing field '{key}'")
    value = obj[key]
    ok = isinstance(value, types) and not (isinstance(value, bool) and bool not in types)
    if not ok:
        names = "/".join("null" if t is type(None) else t.__name__ for t in types)
        raise Malformed(f"field '{key}' must be {names}, got {type(value).__name__}")
    return value


def parse_ts(value: str) -> datetime:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise Malformed(f"'{q(value)}' is not an ISO 8601 timestamp") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def to_port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise Malformed(f"port '{q(value)}' is not a number")
    if isinstance(value, str) and not re.fullmatch(r"[0-9]+", value.strip()):
        raise Malformed(f"port '{q(value)}' is not a number")
    port = int(value)
    if not 0 <= port <= 65535:
        raise Malformed(f"port {port} is out of range 0-65535")
    return port


SENSITIVE_PORTS = {22: "SSH (22)", 3389: "RDP (3389)"}
ALL_SENSITIVE = ", ".join(SENSITIVE_PORTS.values())


def covered(lo: int, hi: int) -> list[str]:
    if lo > hi:
        raise Malformed(f"port range {lo}-{hi} is reversed")
    return [name for port, name in SENSITIVE_PORTS.items() if lo <= port <= hi]


def hit_ports(specs: Any) -> list[str]:
    """SSH/RDP covered by port specs like ['22', '3380-3400', '*']. Empty/None = all ports."""
    if not specs:
        return list(SENSITIVE_PORTS.values())
    found: list[str] = []
    for spec in specs:
        if isinstance(spec, str) and spec.strip() == "*":
            return list(SENSITIVE_PORTS.values())
        text = str(spec).strip() if isinstance(spec, (int, str)) and not isinstance(spec, bool) else ""
        lo_s, _, hi_s = text.partition("-")
        lo, hi = to_port(lo_s), to_port(hi_s if hi_s else lo_s)
        found += [n for n in covered(lo, hi) if n not in found]
    return found


def each(items: list[Any], label: str, evaluate: Callable[[Any], str | None]) -> str | None:
    """Evaluate every item. Any FAIL wins; otherwise any error -> Malformed; else PASS."""
    fails: list[str] = []
    errors: list[str] = []
    for i, item in enumerate(items):
        try:
            msg = evaluate(item)
        except Malformed as e:
            errors.append(f"{label} {i}: {e}")
        else:
            if msg:
                fails.append(msg)
    if fails:
        return "; ".join(fails)
    if errors:
        raise Malformed("; ".join(errors))
    return None


def only_bool(obj: Any, key: str) -> bool:
    return bool(field(obj, key, bool))


# ------------------------------------------------------------------- AWS

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


@check("AWS-S3-01", "S3 bucket blocks public access", "HIGH", "aws", "s3_buckets", "name")
def s3_block_public(res: Any, now: datetime) -> str | None:
    pab = field(res, "public_access_block", dict, type(None))
    if pab is None:
        return "No public access block is configured on the bucket"
    flags = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
    off = []
    bad = []
    for flag in flags:
        value = pab.get(flag, False)  # a missing flag means "not blocked"
        if not isinstance(value, bool):
            bad.append(flag)
        elif not value:
            off.append(flag)
    if off:
        return "Public access block setting(s) not enabled: " + ", ".join(off)
    if bad:
        raise Malformed("non-boolean public access block setting(s): " + ", ".join(bad))
    return None


@check(
    "AWS-EC2-01", "Security group doesn't expose SSH or RDP to the internet",
    "CRITICAL", "aws", "security_groups", "group_id",
)  # fmt: skip
def sg_open_admin_ports(res: Any, now: datetime) -> str | None:
    def rule_check(rule: Any) -> str | None:
        proto = field(rule, "protocol", str).strip().lower()
        cidrs = field(rule, "cidrs", list)
        if proto not in ("tcp", "-1", "all"):
            return None
        if not all(isinstance(c, str) for c in cidrs):
            raise Malformed("cidrs must be strings")
        sources = [c.strip() for c in cidrs if c.strip() in OPEN_CIDRS]
        if not sources:
            return None
        if proto == "tcp":
            lo, hi = to_port(rule.get("from_port")), to_port(rule.get("to_port"))
            hit = covered(lo, hi)
            what = f"tcp/{lo}" if lo == hi else f"tcp/{lo}-{hi}"
        else:
            hit, what = list(SENSITIVE_PORTS.values()), "all protocols and ports"
        if not hit:
            return None
        return f"Ingress rule allows {what} from {', '.join(sources)}, exposing {', '.join(hit)}"

    return each(field(res, "ingress", list), "ingress rule", rule_check)


@check("AWS-IAM-01", "Console users have MFA", "HIGH", "aws", "iam_users", "user_name")
def iam_mfa(res: Any, now: datetime) -> str | None:
    if only_bool(res, "console_access") and not only_bool(res, "mfa_enabled"):
        return "Console access is enabled but MFA is not enabled"
    return None


@check("AWS-IAM-02", "No active access key is older than 90 days", "MEDIUM", "aws", "iam_users", "user_name")
def iam_old_keys(res: Any, now: datetime) -> str | None:
    def key_check(key: Any) -> str | None:
        if field(key, "status", str).strip().lower() != "active":
            return None
        created = parse_ts(field(key, "created_at", str))
        age = now - created
        if age > timedelta(days=90):  # exactly 90 days is still OK
            return (
                f"Active access key {q(key.get('key_id'))} was created {created.date()}, "
                f"{age.days} days before the snapshot (limit is 90)"
            )
        return None

    return each(field(res, "access_keys", list), "access key", key_check)


@check("AWS-RDS-01", "RDS instance isn't publicly accessible", "HIGH", "aws", "rds_instances", "db_instance_id")
def rds_public(res: Any, now: datetime) -> str | None:
    if only_bool(res, "publicly_accessible"):
        return "Instance is publicly accessible"
    return None


# ----------------------------------------------------------------- Azure


@check("AZ-STG-01", "Storage account blocks public blob access", "HIGH", "azure", "storage_accounts", "name")
def az_blob_public(res: Any, now: datetime) -> str | None:
    if only_bool(res, "allow_blob_public_access"):
        return "Public blob access is allowed on the storage account"
    return None


AZ_INTERNET = {"*", "internet", "any", "0.0.0.0/0", "0.0.0.0", "::/0"}


@check(
    "AZ-NSG-01", "NSG doesn't expose SSH or RDP to the internet",
    "CRITICAL", "azure", "network_security_groups", "name",
)  # fmt: skip
def az_nsg_open_admin_ports(res: Any, now: datetime) -> str | None:
    def rule_check(rule: Any) -> str | None:
        if field(rule, "direction", str).strip().lower() != "inbound":
            return None
        if field(rule, "access", str).strip().lower() != "allow":
            return None
        proto = field(rule, "protocol", str).strip().lower()
        source = field(rule, "source", str).strip()
        if proto not in ("tcp", "*") or source.lower() not in AZ_INTERNET:
            return None
        ports = field(rule, "destination_ports", str)
        hit = hit_ports(ports.split(","))
        if not hit:
            return None
        return (
            f"Rule '{q(rule.get('name'))}' allows inbound {field(rule, 'protocol', str)} "
            f"port(s) {q(ports)} from {q(source)}, exposing {', '.join(hit)}"
        )

    return each(field(res, "rules", list), "rule", rule_check)


# ------------------------------------------------------------------- GCP

GCS_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


@check("GCP-GCS-01", "Bucket isn't public", "HIGH", "gcp", "gcs_buckets", "name")
def gcs_public(res: Any, now: datetime) -> str | None:
    def binding_check(binding: Any) -> str | None:
        members = field(binding, "members", list)
        public = [m for m in members if isinstance(m, str) and m in GCS_PUBLIC_MEMBERS]
        if public:
            return f"Role {q(binding.get('role'))} is granted to {', '.join(public)}"
        return None

    return each(field(res, "iam_bindings", list), "binding", binding_check)


@check("GCP-GCS-02", "Bucket uses uniform bucket-level access", "LOW", "gcp", "gcs_buckets", "name")
def gcs_uniform(res: Any, now: datetime) -> str | None:
    if not only_bool(res, "uniform_bucket_level_access"):
        return "Uniform bucket-level access is disabled"
    return None


@check(
    "GCP-VPC-01", "Firewall rule doesn't expose SSH or RDP to the internet",
    "CRITICAL", "gcp", "firewall_rules", "name",
)  # fmt: skip
def gcp_fw_open_admin_ports(res: Any, now: datetime) -> str | None:
    if not isinstance(res, dict):
        raise Malformed("record is not an object")
    disabled = res.get("disabled", False)
    if not isinstance(disabled, bool):
        raise Malformed("field 'disabled' must be bool")
    direction = res.get("direction", "INGRESS")
    if not isinstance(direction, str):
        raise Malformed("field 'direction' must be str")
    if disabled or direction.upper() != "INGRESS":
        return None
    ranges = res.get("source_ranges") or []
    if not isinstance(ranges, list):
        raise Malformed("field 'source_ranges' must be list")
    sources = [r.strip() for r in ranges if isinstance(r, str) and r.strip() in OPEN_CIDRS]
    if not sources:
        return None

    def allowed_check(entry: Any) -> str | None:
        proto = str(field(entry, "IPProtocol", str)).strip().lower()
        if proto == "all":
            hit, what = list(SENSITIVE_PORTS.values()), "all protocols and ports"
        elif proto in ("tcp", "6"):
            ports = entry.get("ports")
            if ports is not None and not isinstance(ports, list):
                raise Malformed("field 'ports' must be list")
            hit = hit_ports(ports)
            what = "tcp/" + (",".join(q(p) for p in ports) if ports else "all ports")
        else:
            return None
        if not hit:
            return None
        return f"Ingress rule allows {what} from {', '.join(sources)}, exposing {', '.join(hit)}"

    return each(field(res, "allowed", list), "allowed entry", allowed_check)
