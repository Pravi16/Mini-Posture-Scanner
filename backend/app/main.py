"""REST API."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query
from pydantic import BaseModel

from . import db
from .checks import REGISTRY
from .engine import inventory_path, load_inventory, run_scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("gauntlet.api")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    db.fail_interrupted()
    yield


app = FastAPI(title="Mini Gauntlet", lifespan=lifespan)


class ScanRequest(BaseModel):
    account_ids: list[str] | None = None


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/checks")
def checks() -> list[dict[str, str]]:
    return [
        {"id": c.id, "title": c.title, "severity": c.severity, "provider": c.provider, "collection": c.collection}
        for c in REGISTRY.values()
    ]


def execute_scan(scan_id: str, account_ids: list[str] | None) -> None:
    try:
        db.complete_scan(scan_id, run_scan(inventory_path(), account_ids))
    except Exception as e:  # whole scan crashed, e.g. unreadable snapshot
        log.exception("scan %s failed", scan_id)
        db.fail_scan(scan_id, f"{type(e).__name__}: {e}")


@app.post("/api/scans", status_code=202)
def start_scan(tasks: BackgroundTasks, body: ScanRequest | None = None) -> dict[str, Any]:
    requested = body.account_ids if body else None
    if requested is not None and not requested:
        raise HTTPException(422, "account_ids must not be empty")
    try:
        known = [str(a["account_id"]) for a in load_inventory()["accounts"]]
    except Exception:  # unreadable snapshot: let the scan itself fail and say why
        known = None
    if requested is not None and known is not None:
        unknown = sorted(set(requested) - set(known))
        if unknown:
            raise HTTPException(422, f"unknown account_ids: {', '.join(unknown)}")
    ids = list(dict.fromkeys(requested)) if requested is not None else (known or [])
    scan_id = db.create_scan(ids)
    tasks.add_task(execute_scan, scan_id, ids if requested is not None else None)
    scan = db.get_scan(scan_id)
    assert scan is not None
    return scan


@app.get("/api/scans")
def scans() -> list[dict[str, Any]]:
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
def scan(scan_id: str) -> dict[str, Any]:
    found = db.get_scan(scan_id)
    if found is None:
        raise HTTPException(404, "scan not found")
    return found


@app.get("/api/scans/{scan_id}/findings")
def findings(
    scan_id: str,
    status: str | None = None,
    severity: str | None = None,
    provider: str | None = None,
    account_id: str | None = None,
    check_id: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
) -> dict[str, Any]:
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "scan not found")
    filters = {
        "status": status, "severity": severity, "provider": provider,
        "account_id": account_id, "check_id": check_id,
    }  # fmt: skip
    return db.list_findings(scan_id, filters, page, page_size)
