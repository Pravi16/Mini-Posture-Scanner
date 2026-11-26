"""One test group per check: PASS, FAIL, CANNOT_SCAN and the catalog's edge cases."""

from datetime import datetime, timezone

import pytest

from app.checks import CANNOT_SCAN, FAIL, PASS, REGISTRY
from app.engine import evaluate

NOW = datetime(2026, 10, 1, tzinfo=timezone.utc)


def run(check_id, resource):
    account = {"provider": REGISTRY[check_id].provider, "account_id": "acc"}
    f = evaluate(REGISTRY[check_id], account, resource, NOW)
    return f["status"], f["details"]


def status(check_id, resource):
    return run(check_id, resource)[0]


def test_catalog_has_the_ten_checks():
    assert list(REGISTRY) == [
        "AWS-S3-01", "AWS-EC2-01", "AWS-IAM-01", "AWS-IAM-02", "AWS-RDS-01",
        "AZ-STG-01", "AZ-NSG-01", "GCP-GCS-01", "GCP-GCS-02", "GCP-VPC-01",
    ]  # fmt: skip
    sev = {c.id: c.severity for c in REGISTRY.values()}
    assert sev["AWS-EC2-01"] == sev["AZ-NSG-01"] == sev["GCP-VPC-01"] == "CRITICAL"
    assert sev["GCP-GCS-02"] == "LOW" and sev["AWS-IAM-02"] == "MEDIUM"


# ---- AWS-S3-01
ALL_ON = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}


def test_s3():
    assert status("AWS-S3-01", {"name": "b", "public_access_block": ALL_ON}) == PASS
    s, d = run("AWS-S3-01", {"name": "b", "public_access_block": {**ALL_ON, "block_public_acls": False}})
    assert s == FAIL and "block_public_acls" in d
    s, d = run("AWS-S3-01", {"name": "b", "public_access_block": None})
    assert s == FAIL and "No public access block" in d
    assert status("AWS-S3-01", {"name": "b", "public_access_block": {}}) == FAIL  # missing flags = not blocked
    assert (
        status("AWS-S3-01", {"name": "b", "public_access_block": {**ALL_ON, "block_public_acls": "yes"}}) == CANNOT_SCAN
    )
    assert status("AWS-S3-01", {"name": "b", "public_access_block": "oops"}) == CANNOT_SCAN
    assert status("AWS-S3-01", {"name": "b"}) == CANNOT_SCAN
    assert status("AWS-S3-01", "not-an-object") == CANNOT_SCAN


# ---- AWS-EC2-01
def sg(*rules):
    return {"group_id": "sg-1", "ingress": list(rules)}


def tcp(lo, hi, *cidrs):
    return {"protocol": "tcp", "from_port": lo, "to_port": hi, "cidrs": list(cidrs)}


def test_sg_pass_cases():
    assert status("AWS-EC2-01", sg(tcp(443, 443, "0.0.0.0/0", "::/0"))) == PASS
    assert status("AWS-EC2-01", sg(tcp(22, 22, "203.0.113.0/24"))) == PASS
    assert status("AWS-EC2-01", sg({"protocol": "udp", "from_port": 53, "to_port": 53, "cidrs": ["0.0.0.0/0"]})) == PASS
    assert status("AWS-EC2-01", sg({"protocol": "udp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]})) == PASS
    assert status("AWS-EC2-01", sg(tcp(23, 3388, "0.0.0.0/0"))) == PASS  # range just misses both
    assert status("AWS-EC2-01", sg()) == PASS


@pytest.mark.parametrize(
    "rule,expected",
    [
        (tcp(22, 22, "0.0.0.0/0"), "SSH (22)"),
        (tcp(3389, 3389, "0.0.0.0/0"), "RDP (3389)"),
        (tcp(3000, 3500, "0.0.0.0/0"), "RDP (3389)"),  # range containing the port
        (tcp(0, 65535, "0.0.0.0/0"), "SSH (22), RDP (3389)"),
        (tcp(22, 22, "::/0"), "::/0"),  # IPv6 anywhere
        ({"protocol": "-1", "from_port": None, "to_port": None, "cidrs": ["0.0.0.0/0"]}, "all protocols"),
        (tcp(20, 25, "10.0.0.0/8", "0.0.0.0/0"), "0.0.0.0/0"),
    ],
)
def test_sg_fail_cases(rule, expected):
    s, d = run("AWS-EC2-01", sg(rule))
    assert s == FAIL and expected in d


def test_sg_cannot_scan():
    assert status("AWS-EC2-01", sg(tcp("twenty-two", 22, "0.0.0.0/0"))) == CANNOT_SCAN
    assert status("AWS-EC2-01", sg(tcp(22, None, "0.0.0.0/0"))) == CANNOT_SCAN
    assert status("AWS-EC2-01", sg(tcp(90, 80, "0.0.0.0/0"))) == CANNOT_SCAN  # reversed
    assert status("AWS-EC2-01", {"group_id": "x", "ingress": "nope"}) == CANNOT_SCAN
    assert status("AWS-EC2-01", {"group_id": "x"}) == CANNOT_SCAN
    # a real FAIL in one rule is not hidden by a broken rule next to it
    assert status("AWS-EC2-01", sg(tcp("x", 22, "0.0.0.0/0"), tcp(22, 22, "0.0.0.0/0"))) == FAIL


# ---- AWS-IAM-01
def test_iam_mfa():
    assert status("AWS-IAM-01", {"user_name": "a", "console_access": True, "mfa_enabled": True}) == PASS
    assert status("AWS-IAM-01", {"user_name": "a", "console_access": False, "mfa_enabled": False}) == PASS
    assert status("AWS-IAM-01", {"user_name": "a", "console_access": True, "mfa_enabled": False}) == FAIL
    assert status("AWS-IAM-01", {"user_name": "a", "console_access": "yes", "mfa_enabled": False}) == CANNOT_SCAN
    assert status("AWS-IAM-01", {"user_name": "a", "console_access": True}) == CANNOT_SCAN


# ---- AWS-IAM-02 (snapshot is 2026-10-01)
def user(*keys):
    return {
        "user_name": "u",
        "access_keys": [{"key_id": f"k{i}", "status": s, "created_at": c} for i, (s, c) in enumerate(keys)],
    }


def test_iam_key_age_boundary():
    assert status("AWS-IAM-02", user(("Active", "2026-07-03T00:00:00Z"))) == PASS  # exactly 90 days
    s, d = run("AWS-IAM-02", user(("Active", "2026-07-02T00:00:00Z")))  # 91 days
    assert s == FAIL and "91 days" in d
    assert status("AWS-IAM-02", user(("Active", "2026-07-02T23:59:59Z"))) == FAIL  # 90 days + 1 second: older than 90
    assert status("AWS-IAM-02", user(("Active", "2026-07-03T00:00:00+00:00"))) == PASS


def test_iam_key_other_cases():
    assert status("AWS-IAM-02", user()) == PASS
    assert status("AWS-IAM-02", user(("Inactive", "2020-01-01T00:00:00Z"))) == PASS  # inactive keys ignored
    assert status("AWS-IAM-02", user(("Inactive", "2020-01-01T00:00:00Z"), ("Active", "2025-11-15T00:00:00Z"))) == FAIL
    assert status("AWS-IAM-02", user(("Active", "not-a-date"))) == CANNOT_SCAN
    assert status("AWS-IAM-02", user(("Inactive", "not-a-date"))) == PASS
    assert status("AWS-IAM-02", {"user_name": "u", "access_keys": None}) == CANNOT_SCAN


def test_iam_key_age_uses_snapshot_not_clock():
    # A key created in the future relative to the real clock but old relative to nothing: always PASS
    assert status("AWS-IAM-02", user(("Active", "2099-01-01T00:00:00Z"))) == PASS


# ---- AWS-RDS-01
def test_rds():
    assert status("AWS-RDS-01", {"db_instance_id": "d", "publicly_accessible": False}) == PASS
    assert status("AWS-RDS-01", {"db_instance_id": "d", "publicly_accessible": True}) == FAIL
    assert status("AWS-RDS-01", {"db_instance_id": "d", "publicly_accessible": "true"}) == CANNOT_SCAN
    assert status("AWS-RDS-01", {"db_instance_id": "d"}) == CANNOT_SCAN


# ---- AZ-STG-01
def test_azure_storage():
    assert status("AZ-STG-01", {"name": "s", "allow_blob_public_access": False}) == PASS
    assert status("AZ-STG-01", {"name": "s", "allow_blob_public_access": True}) == FAIL
    assert status("AZ-STG-01", {"name": "s", "allow_blob_public_access": None}) == CANNOT_SCAN


# ---- AZ-NSG-01
def nsg(**kw):
    rule = {
        "name": "r",
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "source": "Internet",
        "destination_ports": "22",
    }
    rule.update(kw)
    return {"name": "n", "rules": [rule]}


@pytest.mark.parametrize("kw", [{}, {"source": "*"}, {"source": "0.0.0.0/0"}, {"destination_ports": "3380-3400"},
                                {"destination_ports": "80,3389"}, {"destination_ports": "*"}, {"protocol": "*"},
                                {"source": "internet"}])  # fmt: skip
def test_nsg_fail(kw):
    assert status("AZ-NSG-01", nsg(**kw)) == FAIL


@pytest.mark.parametrize("kw", [{"access": "Deny"}, {"direction": "Outbound"}, {"source": "10.0.0.0/8"},
                                {"destination_ports": "443"}, {"destination_ports": "23-3388"},
                                {"protocol": "Udp"}, {"protocol": "Icmp", "destination_ports": "*"}])  # fmt: skip
def test_nsg_pass(kw):
    assert status("AZ-NSG-01", nsg(**kw)) == PASS


def test_nsg_cannot_scan_and_empty():
    assert status("AZ-NSG-01", nsg(destination_ports="ssh")) == CANNOT_SCAN
    assert status("AZ-NSG-01", nsg(destination_ports="")) == CANNOT_SCAN
    assert status("AZ-NSG-01", {"name": "n", "rules": [{"name": "r"}]}) == CANNOT_SCAN
    assert status("AZ-NSG-01", {"name": "n", "rules": []}) == PASS
    # Deny/Outbound rules are never evaluated, so junk ports in them don't matter
    assert status("AZ-NSG-01", nsg(access="Deny", destination_ports="junk")) == PASS


# ---- GCP-GCS-01 / 02
def bucket(members, uniform=True):
    return {
        "name": "b",
        "uniform_bucket_level_access": uniform,
        "iam_bindings": [{"role": "roles/x", "members": members}],
    }


def test_gcs_public():
    assert status("GCP-GCS-01", bucket(["group:a@example.com"])) == PASS
    assert status("GCP-GCS-01", {"name": "b", "iam_bindings": []}) == PASS
    s, d = run("GCP-GCS-01", bucket(["allUsers"]))
    assert s == FAIL and "allUsers" in d
    assert status("GCP-GCS-01", bucket(["user:p@example.com", "allAuthenticatedUsers"])) == FAIL
    assert status("GCP-GCS-01", {"name": "b", "iam_bindings": [{"role": "r", "members": "allUsers"}]}) == CANNOT_SCAN
    assert status("GCP-GCS-01", {"name": "b"}) == CANNOT_SCAN


def test_gcs_uniform():
    assert status("GCP-GCS-02", bucket([], uniform=True)) == PASS
    assert status("GCP-GCS-02", bucket([], uniform=False)) == FAIL
    assert status("GCP-GCS-02", {"name": "b", "uniform_bucket_level_access": "no"}) == CANNOT_SCAN


# ---- GCP-VPC-01
def fw(**kw):
    rule = {"name": "f", "direction": "INGRESS", "disabled": False, "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}  # fmt: skip
    rule.update(kw)
    return rule


@pytest.mark.parametrize("kw", [{}, {"allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]},
                                {"allowed": [{"IPProtocol": "tcp", "ports": ["3000-4000"]}]},
                                {"allowed": [{"IPProtocol": "all"}]}, {"allowed": [{"IPProtocol": "tcp"}]},
                                {"source_ranges": ["::/0"]}, {"direction": "ingress"}])  # fmt: skip
def test_firewall_fail(kw):
    assert status("GCP-VPC-01", fw(**kw)) == FAIL


@pytest.mark.parametrize("kw", [{"disabled": True}, {"direction": "EGRESS"}, {"source_ranges": ["35.235.240.0/20"]},
                                {"allowed": [{"IPProtocol": "tcp", "ports": ["8000-9000"]}]},
                                {"allowed": [{"IPProtocol": "udp", "ports": ["22"]}]},
                                {"allowed": [{"IPProtocol": "icmp"}]}, {"source_ranges": []}])  # fmt: skip
def test_firewall_pass(kw):
    assert status("GCP-VPC-01", fw(**kw)) == PASS


def test_firewall_cannot_scan():
    assert status("GCP-VPC-01", fw(allowed=[{"IPProtocol": "tcp", "ports": ["ssh"]}])) == CANNOT_SCAN
    assert status("GCP-VPC-01", fw(disabled="no")) == CANNOT_SCAN
    assert status("GCP-VPC-01", fw(allowed="tcp:22")) == CANNOT_SCAN
    # a disabled rule is never evaluated, even if its ports are junk
    assert status("GCP-VPC-01", fw(disabled=True, allowed="junk")) == PASS


def test_untrusted_description_is_never_copied_into_details():
    rule = fw(description="<img src=x onerror=alert(1)>")
    s, d = run("GCP-VPC-01", rule)
    assert s == FAIL and "<img" not in d
