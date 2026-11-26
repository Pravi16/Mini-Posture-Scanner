# Mini Gauntlet — cloud posture scanner

A small scanner that reads a snapshot of cloud-account configuration (`data/inventory.json`), runs ten security checks
against it, stores the findings and shows them in a dashboard. Python API + React/TypeScript dashboard, Docker, GitHub Actions.

**Green CI run for the final commit:** `https://github.com/Pravi16/Mini-Posture-Scanner/actions/runs/45759422915`

## Run it

```bash
docker compose up --build
```

- Dashboard: http://localhost:3000 — API: http://localhost:8000 (`/docs` for the OpenAPI page)
- The scan history lives in the `gauntlet-data` Docker volume and survives restarts; `docker compose down -v` deletes it.
- The snapshot is mounted read-only from `./data`. Point the API somewhere else with the `INVENTORY_PATH` environment variable.

Other settings: `DATABASE_PATH` (default `data/gauntlet.db`), `SCAN_WORKERS` (concurrent accounts, default 4).

### Without Docker

```bash
cd backend && pip install -r requirements-dev.txt && uvicorn app.main:app --port 8000   # Python 3.10+
cd frontend && npm ci && npm run dev                                                     # http://localhost:3000, proxies /api to :8000
```

## Tests and checks

```bash
cd backend  && pytest -q && ruff check . && ruff format --check . && mypy app
cd frontend && npm test && npm run lint && npm run typecheck
```

- Backend: 85 tests. Every check has PASS / FAIL / CANNOT_SCAN cases plus the catalog's edge cases (port ranges, `::/0`,
  Deny and Outbound rules, disabled rules, a key exactly 90 days old, a key 1 second over). One test pins every finding
  of the real snapshot (27 PASS, 18 FAIL, 4 CANNOT_SCAN → score 60.0). API tests cover start/read/filter/paginate, 404 and
  422, a failed scan, and persistence across a restart. Timing tests check that accounts really run concurrently (about 3 s,
  not 8 s).
- Frontend: 13 Vitest + React Testing Library tests (list, empty/error states, polling, Run scan, filters, pagination, and
  that snapshot strings are rendered as text and never as HTML).

## Architecture

```
backend/app/checks.py   the ten checks + registry (@check decorator)
backend/app/engine.py   load snapshot, evaluate resources, scan accounts in a ThreadPoolExecutor, score()
backend/app/db.py       SQLite (stdlib sqlite3): scans + findings, summary queries, ordering, filters
backend/app/main.py     FastAPI routes; scans run as background tasks
frontend/src/           Scans page, Scan page, small fetch + polling hook (no router, no UI library)
```

A check is one function: it gets a resource and the snapshot time, returns `None` (PASS) or a details string (FAIL), or
raises `Malformed` (CANNOT_SCAN). Adding a check means writing one decorated function in `checks.py`; the engine, API and
dashboard pick it up from the registry. The engine wraps every resource so one bad record (or a crashing check) becomes a
CANNOT_SCAN finding and a logged warning, never a failed scan.

A scan is created as RUNNING, runs in a background task, and then findings are written together with the switch to COMPLETED in
one transaction. If the whole scan crashes (for example the snapshot is unreadable) it becomes FAILED with the error. Scores
are computed from the stored findings when read, so there is no second copy of the numbers to keep in sync.

## Decisions and assumptions

- **Minimal stack:** stdlib `sqlite3` instead of an ORM, a hash-based two-page UI instead of a router, plain CSS.
- **Rounding:** the score uses `Decimal` with round-half-up (Python's `round()` rounds halves to even: 6.25 would give 6.2).
- **Age rule:** a key is "older than 90 days" when `snapshot_taken_at − created_at > 90 days` exactly; a key exactly 90 days old passes.
  Only Active keys count.
- **SSH/RDP exposure:** only TCP rules and "all protocols" count (SSH/RDP are TCP); UDP and ICMP rules are ignored. A rule
  with no ports (GCP) or `*` (Azure) means all ports. "The internet" is `0.0.0.0/0` or `::/0`, plus `Internet`, `*` and `Any` for Azure.
- **Azure NSG:** the data has no rule priority, so a Deny rule does not cancel an Allow rule; only inbound Allow rules are evaluated.
- **S3:** `public_access_block: null` is a FAIL (nothing configured); all four flags must be `true`; a missing flag counts as
  not enabled; a non-boolean flag, or a missing `public_access_block` key, is CANNOT_SCAN.
- **IAM-01:** users without console access pass. **GCS-01:** `allUsers` and `allAuthenticatedUsers` both count as public.
- **Malformed data** is only reported when it matters: ports are parsed only for rules that could expose the internet, so a
  disabled rule or a Deny rule with junk ports is ignored. A FAIL in one rule is never hidden by a broken rule next to it.
- **Untrusted strings:** React escapes everything, there is no `dangerouslySetInnerHTML`, and rule descriptions (which hold
  HTML in the sample data) are never copied into findings at all. Details only quote ports, CIDRs, rule names and key IDs,
  truncated to 80 characters.
- **API:** `page_size` above 100 or `page` below 1 returns 422 (not clamped); unknown filter values return an empty page; a
  scan still RUNNING when the API restarts is marked FAILED ("Interrupted by a restart"); scan IDs are random UUIDs.
- **Dashboard → API:** the dashboard's nginx proxies `/api` to the API container, so there is no CORS configuration.
- `data/inventory.json` was transcribed from the assignment PDF; the data is identical to the appendix.

## Not done / next

- Stretch goals were not attempted (IaC, live AWS mode, compliance view, scan comparison, image scanning, CSV export/auth).
- The scan runs inside the API process; for production it should be a separate worker (see `DEPLOY.md`).
- SQLite is fine for one API instance; production would use PostgreSQL (see `DEPLOY.md`).
- Base images are pinned to exact tags; I would also pin digests and let Dependabot update them.
- No authentication on the API: anyone who can reach it can start scans.

## Time spent and AI use

Total time: about __ hours (fill in).

| Part | AI-generated first draft | My part |
|---|---|---|
| Scanner engine + 10 checks | ~95% | Read the spec, reviewed the rules and edge cases |
| REST API + SQLite | ~95% | Reviewed, ran it |
| Dashboard (React/TS) | ~95% | Ran it in the browser, reported UI bugs (text wrapping) |
| Tests (backend + frontend) | ~95% | Ran them, reviewed CI failures |
| Docker + compose | ~95% | Built and ran `docker compose up --build` |
| CI (GitHub Actions) | ~95% | Pushed, reported the failing run, applied the fix |
| README + DEPLOY.md | ~90% | Reviewed |

**Overall, roughly 90–95% of the code and text was generated by an AI assistant (Claude).**
I did not hand-edit the generated files, except for pasting in the fixes it gave me.
My part was reading the assignment, running the app and tests, checking the results against the spec,
and reporting problems back (the table text wrapping, and a CI import error that I
fixed by adding `pythonpath = ["."]` to `backend/pyproject.toml`).

**How the AI was used:** it wrote the first version of the backend, dashboard, tests, Dockerfiles, CI
workflow and both documents. It also checked the expected findings against the snapshot by hand and
fixed its own mistakes during development (weak test assertions, and one flaky frontend test).