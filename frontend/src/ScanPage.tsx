import { useState } from "react";
import type { FindingFilters, Severity, Status } from "./api";
import { getFindings, getScan } from "./api";
import { formatDuration, formatScore, formatStart } from "./format";
import { useLoad } from "./usePolling";

const STATUSES: Status[] = ["FAIL", "CANNOT_SCAN", "PASS"];
const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const PROVIDERS = ["aws", "azure", "gcp"];
const NO_FILTERS: FindingFilters = { status: "", severity: "", provider: "", account_id: "" };

export function ScanPage({ id }: { id: string }) {
  const scan = useLoad(() => getScan(id), id, (s) => s.status === "RUNNING");
  const [filters, setFilters] = useState<FindingFilters>(NO_FILTERS);
  const [page, setPage] = useState(1);
  const status = scan.data?.status ?? "";
  const findings = useLoad(
    () => getFindings(id, filters, page),
    `${id}|${status}|${page}|${JSON.stringify(filters)}`,
  );

  function setFilter(name: keyof FindingFilters, value: string) {
    setFilters({ ...filters, [name]: value });
    setPage(1);
  }

  if (scan.error && !scan.data) {
    return (
      <section>
        <p><a href="#/">← All scans</a></p>
        <p role="alert" className="error">Could not load scan: {scan.error}</p>
      </section>
    );
  }
  if (!scan.data) return <p>Loading scan…</p>;
  const s = scan.data;
  const pages = findings.data ? Math.max(1, Math.ceil(findings.data.total / findings.data.page_size)) : 1;

  return (
    <section>
      <p><a href="#/">← All scans</a></p>
      <div className="row">
        <h1>Scan {s.id.slice(0, 8)}</h1>
        <span className={`badge ${s.status}`}>{s.status}</span>
        <span>Started {formatStart(s.started_at)} · {formatDuration(s.started_at, s.finished_at)}</span>
      </div>
      {s.status === "FAILED" && <p role="alert" className="error">Scan failed: {s.error ?? "unknown error"}</p>}

      <div className="cards">
        <div className="card"><div className="big" aria-label="Overall score">{formatScore(s.score)}</div>Score</div>
        {STATUSES.map((k) => (
          <div className="card" key={k}><div className="big">{s.counts[k]}</div>{k}</div>
        ))}
      </div>

      <h2>FAIL by severity</h2>
      <div className="cards">
        {SEVERITIES.map((k) => (
          <div className="card" key={k}><div className="big">{s.fail_by_severity[k]}</div>{k}</div>
        ))}
      </div>

      <h2>Score per account</h2>
      <table>
        <thead><tr><th>Account</th><th>Provider</th><th>Score</th><th>PASS</th><th>FAIL</th><th>CANNOT_SCAN</th></tr></thead>
        <tbody>
          {s.accounts.map((a) => (
            <tr key={a.account_id}>
              <td>{a.account_id}</td><td>{a.provider ?? "—"}</td><td>{formatScore(a.score)}</td>
              <td>{a.counts.PASS}</td><td>{a.counts.FAIL}</td><td>{a.counts.CANNOT_SCAN}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Findings</h2>
      <div className="row filters">
        <label>Status
          <select value={filters.status} onChange={(e) => setFilter("status", e.target.value)}>
            <option value="">All</option>
            {STATUSES.map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
        <label>Severity
          <select value={filters.severity} onChange={(e) => setFilter("severity", e.target.value)}>
            <option value="">All</option>
            {SEVERITIES.map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
        <label>Provider
          <select value={filters.provider} onChange={(e) => setFilter("provider", e.target.value)}>
            <option value="">All</option>
            {PROVIDERS.map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
        <label>Account
          <select value={filters.account_id} onChange={(e) => setFilter("account_id", e.target.value)}>
            <option value="">All</option>
            {s.accounts.map((a) => <option key={a.account_id}>{a.account_id}</option>)}
          </select>
        </label>
      </div>

      {findings.loading && !findings.data && <p>Loading findings…</p>}
      {findings.error && <p role="alert" className="error">Could not load findings: {findings.error}</p>}
      {findings.data && findings.data.items.length === 0 && <p>No findings match these filters.</p>}
      {findings.data && findings.data.items.length > 0 && (
        <>
          <table>
            <thead>
              <tr><th>Status</th><th>Severity</th><th>Check</th><th>Resource</th><th>Account</th><th>Region</th><th>Details</th></tr>
            </thead>
            <tbody>
              {findings.data.items.map((f) => (
                <tr key={f.id}>
                  <td><span className={`badge ${f.status}`}>{f.status}</span></td>
                  <td className="nowrap">{f.severity}</td>
                  <td className="nowrap" title={f.title}>{f.check_id}</td>
                  <td>{f.resource_id ?? "—"}</td>
                  <td>{f.account_id}</td>
                  <td className="nowrap">{f.region ?? "—"}</td>
                  <td>{f.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="row">
            <button onClick={() => setPage(page - 1)} disabled={page <= 1}>Previous</button>
            <span>Page {findings.data.page} of {pages} · {findings.data.total} findings</span>
            <button onClick={() => setPage(page + 1)} disabled={page >= pages}>Next</button>
          </div>
        </>
      )}
    </section>
  );
}
