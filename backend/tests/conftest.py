import json
import pathlib

import pytest
from fastapi.testclient import TestClient

REAL = pathlib.Path(__file__).resolve().parents[2] / "data" / "inventory.json"


@pytest.fixture
def inventory_file(tmp_path, monkeypatch):
    """The real snapshot with latencies zeroed so API tests are fast."""
    inv = json.loads(REAL.read_text())
    for account in inv["accounts"]:
        account["simulated_latency_ms"] = 0
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inv))
    monkeypatch.setenv("INVENTORY_PATH", str(path))
    return path


@pytest.fixture
def client(tmp_path, monkeypatch, inventory_file):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    with TestClient(__import__("app.main", fromlist=["app"]).app) as c:
        yield c
