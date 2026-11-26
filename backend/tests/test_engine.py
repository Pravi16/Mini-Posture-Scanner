import json
import time
from collections import Counter
from dataclasses import FrozenInstanceError

import pytest

from app import engine
from app.checks import REGISTRY, Check, check
from app.engine import run_scan, score


def write(tmp_path, accounts, snap="2026-10-01T00:00:00Z"):
    p = tmp_path / "inv.json"
    p.write_text(json.dumps({"snapshot_taken_at": snap, "accounts": accounts}))
    return str(p)


def aws(account_id="1", latency=0, errors=None, resources=None):
    return {"provider": "aws", "account_id": account_id, "name": account_id, "simulated_latency_ms": latency,
            "errors": errors or {}, "resources": resources or {}}  # fmt: skip


def test_score_rounding_and_null():
    assert score(0, 0) is None
    assert score(3, 0) == 100.0
    assert score(0, 3) == 0.0
    assert score(2, 1) == 66.7
    assert score(1, 15) == 6.3  # 6.25 rounds half up (Python's round() would give 6.2)
    assert score(27, 18) == 60.0


def test_error_collection_gives_one_account_level_cannot_scan_per_check(tmp_path):
    f = run_scan(write(tmp_path, [aws(errors={"iam_users": "AccessDenied"})]))
    assert {x["check_id"] for x in f} == {"AWS-IAM-01", "AWS-IAM-02"}
    assert all(x["status"] == "CANNOT_SCAN" and x["resource_id"] is None and "AccessDenied" in x["details"] for x in f)
    assert len(f) == 2


def test_errors_win_over_resources(tmp_path):
    inv = aws(
        errors={"rds_instances": "Boom"},
        resources={"rds_instances": [{"db_instance_id": "d", "publicly_accessible": True}]},
    )
    f = run_scan(write(tmp_path, [inv]))
    assert [(x["status"], x["resource_id"]) for x in f] == [("CANNOT_SCAN", None)]


def test_missing_collection_produces_no_findings(tmp_path):
    assert run_scan(write(tmp_path, [aws()])) == []


def test_only_checks_for_the_accounts_provider_run(tmp_path):
    inv = aws(resources={"gcs_buckets": [{"name": "b"}], "rds_instances": []})
    assert run_scan(write(tmp_path, [inv])) == []


def test_bad_record_never_stops_the_scan(tmp_path, caplog):
    rds = [{"db_instance_id": "ok", "publicly_accessible": False}, "garbage", None, 5,
           {"db_instance_id": "bad", "publicly_accessible": "maybe"}, {"db_instance_id": "pub", "publicly_accessible": True}]  # fmt: skip
    with caplog.at_level("WARNING"):
        f = run_scan(write(tmp_path, [aws(resources={"rds_instances": rds})]))
    assert Counter(x["status"] for x in f) == {"CANNOT_SCAN": 4, "PASS": 1, "FAIL": 1}
    assert "cannot scan" in caplog.text


def test_non_list_collection_is_cannot_scan(tmp_path):
    f = run_scan(write(tmp_path, [aws(resources={"rds_instances": {"oops": 1}})]))
    assert [x["status"] for x in f] == ["CANNOT_SCAN"]


def test_crashing_check_is_contained():
    @check("TEST-CRASH-01", "crash", "LOW", "aws", "crash_things", "name")
    def boom(res, now):
        raise RuntimeError("bug")

    try:
        finding = engine.evaluate(
            REGISTRY["TEST-CRASH-01"], {"provider": "aws", "account_id": "1"}, {"name": "x"}, None
        )
        assert finding["status"] == "CANNOT_SCAN" and "RuntimeError" in finding["details"]
    finally:
        del REGISTRY["TEST-CRASH-01"]


def test_registry_rejects_duplicates():
    with pytest.raises(ValueError):
        check("AWS-S3-01", "dup", "LOW", "aws", "s3_buckets", "name")(lambda r, n: None)


def test_accounts_run_concurrently(tmp_path):
    path = write(tmp_path, [aws(str(i), latency=400) for i in range(4)])
    t = time.monotonic()
    run_scan(path, workers=4)
    parallel = time.monotonic() - t
    t = time.monotonic()
    run_scan(path, workers=1)
    serial = time.monotonic() - t
    assert parallel < 1.0 and serial >= 1.5


def test_account_filter(tmp_path):
    rds = {"rds_instances": [{"db_instance_id": "d", "publicly_accessible": False}]}
    path = write(tmp_path, [aws("1", resources=rds), aws("2", resources=rds)])
    assert {f["account_id"] for f in run_scan(path, ["2"])} == {"2"}


def test_snapshot_time_not_clock_makes_scans_deterministic(tmp_path):
    inv = aws(resources={"iam_users": [{"user_name": "u", "console_access": False, "mfa_enabled": False,
                                         "access_keys": [{"key_id": "k", "status": "Active", "created_at": "2026-07-03T00:00:00Z"}]}]})  # fmt: skip
    assert run_scan(write(tmp_path, [inv], "2026-10-01T00:00:00Z"))[1]["status"] == "PASS"
    assert run_scan(write(tmp_path, [inv], "2026-10-01T00:00:01Z"))[1]["status"] == "FAIL"
    assert run_scan(write(tmp_path, [inv])) == run_scan(write(tmp_path, [inv]))


@pytest.mark.parametrize("content", ["not json", "[]", '{"accounts": {}}', '{"accounts": [], "snapshot_taken_at": "x"}',
                                     '{"accounts": []}'])  # fmt: skip
def test_unreadable_snapshot_raises(tmp_path, content):
    p = tmp_path / "bad.json"
    p.write_text(content)
    with pytest.raises((ValueError, OSError)):  # JSONDecodeError is a ValueError
        run_scan(str(p))
    with pytest.raises(FileNotFoundError):
        run_scan(str(tmp_path / "missing.json"))


def test_the_real_snapshot(inventory_file):
    """Exact expectations for the assignment's inventory.json."""
    f = run_scan(str(inventory_file))
    assert Counter(x["status"] for x in f) == {"PASS": 27, "FAIL": 18, "CANNOT_SCAN": 4}
    assert score(27, 18) == 60.0
    fails = {(x["check_id"], x["resource_id"]) for x in f if x["status"] == "FAIL"}
    assert fails == {
        ("AWS-S3-01", "example-corp-public-downloads"), ("AWS-S3-01", "example-corp-logs"),
        ("AWS-S3-01", "example-corp-dev-scratch"),
        ("AWS-EC2-01", "sg-0a1b2c3d4e5f60002"), ("AWS-EC2-01", "sg-0a1b2c3d4e5f60003"),
        ("AWS-EC2-01", "sg-0a1b2c3d4e5f60004"), ("AWS-EC2-01", "sg-0a1b2c3d4e5f60006"),
        ("AWS-IAM-01", "bob"), ("AWS-IAM-02", "reporting-bot"), ("AWS-IAM-02", "legacy-etl"),
        ("AWS-RDS-01", "analytics-replica"), ("AZ-STG-01", "examplecorppublic"),
        ("AZ-NSG-01", "nsg-jumpbox"), ("AZ-NSG-01", "nsg-mgmt"),
        ("GCP-GCS-01", "example-corp-public-site"), ("GCP-GCS-01", "example-corp-partner-share"),
        ("GCP-GCS-02", "example-corp-ml-data"), ("GCP-VPC-01", "allow-rdp-anywhere"),
    }  # fmt: skip
    cannot = {(x["check_id"], x["account_id"], x["resource_id"]) for x in f if x["status"] == "CANNOT_SCAN"}
    assert cannot == {
        ("AWS-EC2-01", "210987654321", "sg-0b1c2d3e4f5a60002"),
        ("AWS-IAM-01", "210987654321", None), ("AWS-IAM-02", "210987654321", None),
        ("AWS-RDS-01", "210987654321", None),
    }  # fmt: skip
    passed = {(x["check_id"], x["resource_id"]) for x in f if x["status"] == "PASS"}
    assert ("AWS-IAM-02", "ci-deployer") in passed  # key exactly 90 days old
    assert ("AZ-NSG-01", "nsg-locked") in passed  # Deny + Outbound
    assert ("GCP-VPC-01", "allow-all-disabled") in passed and ("GCP-VPC-01", "allow-ssh-egress") in passed
    assert ("AWS-EC2-01", "sg-0a1b2c3d4e5f60001") in passed  # 443 from ::/0 is fine


def test_the_real_snapshot_takes_about_three_seconds():
    t = time.monotonic()
    run_scan(
        "../data/inventory.json" if __import__("os").path.exists("../data/inventory.json") else "data/inventory.json"
    )
    assert 2.9 <= time.monotonic() - t < 5.5  # run serially it would take 8s


def test_check_dataclass_is_frozen():
    c = next(iter(REGISTRY.values()))
    assert isinstance(c, Check)
    with pytest.raises(FrozenInstanceError):
        c.id = "x"  # type: ignore[misc]
