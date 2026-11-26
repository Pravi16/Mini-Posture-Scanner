import json

from app import db


def start(client, **body):
    return client.post("/api/scans", json=body) if body else client.post("/api/scans")


def test_health_and_checks(client):
    assert client.get("/api/health").json() == {"status": "ok"}
    r = client.get("/api/checks")
    assert r.status_code == 200 and len(r.json()) == 10
    assert r.json()[0] == {"id": "AWS-S3-01", "title": "S3 bucket blocks public access", "severity": "HIGH",
                           "provider": "aws", "collection": "s3_buckets"}  # fmt: skip


def test_start_scan_returns_202_running_then_completes(client):
    r = start(client)
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "RUNNING" and body["finished_at"] is None and body["score"] is None
    assert len(body["account_ids"]) == 4
    done = client.get(f"/api/scans/{body['id']}").json()
    assert done["status"] == "COMPLETED" and done["finished_at"]
    assert done["counts"] == {"PASS": 27, "FAIL": 18, "CANNOT_SCAN": 4}
    assert done["score"] == 60.0
    assert done["fail_by_severity"] == {"CRITICAL": 7, "HIGH": 8, "MEDIUM": 2, "LOW": 1}


def test_scan_detail_numbers_overall_and_per_account(client):
    sid = start(client).json()["id"]
    d = client.get(f"/api/scans/{sid}").json()
    assert sum(d["fail_by_severity"].values()) == 18
    assert d["fail_by_severity"] == {"CRITICAL": 7, "HIGH": 8, "MEDIUM": 2, "LOW": 1}
    acc = {a["account_id"]: a for a in d["accounts"]}
    assert acc["123456789012"]["counts"] == {"PASS": 14, "FAIL": 10, "CANNOT_SCAN": 0}
    assert acc["123456789012"]["score"] == 58.3
    assert acc["210987654321"]["counts"] == {"PASS": 2, "FAIL": 1, "CANNOT_SCAN": 4}
    assert acc["210987654321"]["score"] == 66.7  # CANNOT_SCAN is left out of the score
    assert acc["210987654321"]["provider"] == "aws"
    assert acc["8f14e45f-ceea-4e7a-9d3b-2f6c1a0b7d21"]["score"] == 57.1
    assert acc["example-corp-gcp"]["counts"] == {"PASS": 7, "FAIL": 4, "CANNOT_SCAN": 0}
    assert acc["example-corp-gcp"]["score"] == 63.6


def test_scan_of_one_account_only(client):
    r = start(client, account_ids=["8f14e45f-ceea-4e7a-9d3b-2f6c1a0b7d21"])
    assert r.status_code == 202 and r.json()["account_ids"] == ["8f14e45f-ceea-4e7a-9d3b-2f6c1a0b7d21"]
    d = client.get(f"/api/scans/{r.json()['id']}").json()
    assert d["counts"] == {"PASS": 4, "FAIL": 3, "CANNOT_SCAN": 0}
    assert d["score"] == 57.1


def test_422_for_empty_and_unknown_accounts(client):
    assert client.post("/api/scans", json={"account_ids": []}).status_code == 422
    assert client.post("/api/scans", json={"account_ids": ["nope"]}).status_code == 422
    assert client.post("/api/scans", json={"account_ids": ["123456789012", "nope"]}).status_code == 422
    assert client.post("/api/scans", json={"account_ids": "123456789012"}).status_code == 422
    assert client.get("/api/scans").json() == []  # nothing was created


def test_404_for_unknown_scan(client):
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/nope/findings").status_code == 404


def test_list_scans_newest_first(client):
    ids = [start(client).json()["id"] for _ in range(3)]
    listed = client.get("/api/scans").json()
    assert [s["id"] for s in listed] == ids[::-1]
    assert {"id", "status", "started_at", "finished_at", "account_ids", "score", "counts"} <= set(listed[0])


def test_findings_shape_and_total(client):
    sid = start(client).json()["id"]
    r = client.get(f"/api/scans/{sid}/findings").json()
    assert (r["total"], r["page"], r["page_size"], len(r["items"])) == (49, 1, 25, 25)
    assert set(r["items"][0]) == {"id", "scan_id", "check_id", "title", "provider", "account_id", "region",
                                   "resource_id", "status", "severity", "details"}  # fmt: skip
    assert r["items"][0]["scan_id"] == sid


def test_findings_order(client):
    sid = start(client).json()["id"]
    items = client.get(f"/api/scans/{sid}/findings?page_size=100").json()["items"]
    rank_s = {"FAIL": 0, "CANNOT_SCAN": 1, "PASS": 2}
    rank_v = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    keys = [(rank_s[i["status"]], rank_v[i["severity"]], i["check_id"], i["resource_id"] or "") for i in items]
    assert keys == sorted(keys)
    assert items[0]["status"] == "FAIL" and items[0]["severity"] == "CRITICAL"
    assert [i["status"] for i in items][:18] == ["FAIL"] * 18 and items[-1]["status"] == "PASS"


def test_findings_filters_are_case_insensitive_and_combine(client):
    sid = start(client).json()["id"]
    url = f"/api/scans/{sid}/findings"
    assert client.get(url, params={"status": "fail"}).json()["total"] == 18
    assert client.get(url, params={"status": "FAIL"}).json()["total"] == 18
    assert client.get(url, params={"status": "Cannot_Scan"}).json()["total"] == 4
    assert client.get(url, params={"severity": "critical"}).json()["total"] == 18
    assert client.get(url, params={"provider": "AWS"}).json()["total"] == 31
    assert client.get(url, params={"provider": "Azure"}).json()["total"] == 7
    assert client.get(url, params={"provider": "gcp"}).json()["total"] == 11
    assert client.get(url, params={"check_id": "aws-s3-01"}).json()["total"] == 5
    assert client.get(url, params={"account_id": "EXAMPLE-CORP-GCP"}).json()["total"] == 11
    both = client.get(url, params={"status": "fail", "provider": "gcp", "severity": "low"}).json()
    assert both["total"] == 1 and both["items"][0]["check_id"] == "GCP-GCS-02"
    assert client.get(url, params={"status": "bogus"}).json() == {"items": [], "total": 0, "page": 1, "page_size": 25}
    assert client.get(url, params={"status": ""}).json()["total"] == 49  # empty filter = no filter


def test_findings_pagination(client):
    sid = start(client).json()["id"]
    url = f"/api/scans/{sid}/findings"
    p1 = client.get(url, params={"page_size": 20}).json()
    p3 = client.get(url, params={"page_size": 20, "page": 3}).json()
    assert len(p1["items"]) == 20 and len(p3["items"]) == 9 and p3["total"] == 49
    assert client.get(url, params={"page": 99}).json()["items"] == []
    seen = []
    for page in (1, 2, 3):
        seen += [i["id"] for i in client.get(url, params={"page_size": 20, "page": page}).json()["items"]]
    assert len(seen) == len(set(seen)) == 49
    for bad in ({"page": 0}, {"page_size": 0}, {"page_size": 101}, {"page": "x"}):
        assert client.get(url, params=bad).status_code == 422
    assert len(client.get(url, params={"page_size": 100}).json()["items"]) == 49


def test_unreadable_snapshot_marks_scan_failed(client, monkeypatch, tmp_path):
    bad = tmp_path / "broken.json"
    bad.write_text("{not json")
    monkeypatch.setenv("INVENTORY_PATH", str(bad))
    r = client.post("/api/scans")
    assert r.status_code == 202
    d = client.get(f"/api/scans/{r.json()['id']}").json()
    assert d["status"] == "FAILED" and d["finished_at"] and d["error"]
    assert d["score"] is None and d["counts"] == {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    monkeypatch.setenv("INVENTORY_PATH", str(tmp_path / "missing.json"))
    sid = client.post("/api/scans").json()["id"]
    assert client.get(f"/api/scans/{sid}").json()["status"] == "FAILED"


def test_data_survives_restart_and_running_scans_are_failed(client, tmp_path):
    done = start(client).json()["id"]
    stuck = db.create_scan(["x"])  # a scan that was RUNNING when the process died
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as fresh:  # new startup = restart
        assert fresh.get(f"/api/scans/{done}").json()["status"] == "COMPLETED"
        assert fresh.get(f"/api/scans/{done}/findings").json()["total"] == 49
        s = fresh.get(f"/api/scans/{stuck}").json()
        assert s["status"] == "FAILED" and "restart" in s["error"]


def test_scan_with_empty_snapshot_has_null_score(client, tmp_path, monkeypatch):
    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"snapshot_taken_at": "2026-10-01T00:00:00Z", "accounts": []}))
    monkeypatch.setenv("INVENTORY_PATH", str(p))
    d = client.get(f"/api/scans/{client.post('/api/scans').json()['id']}").json()
    assert d["status"] == "COMPLETED" and d["score"] is None
