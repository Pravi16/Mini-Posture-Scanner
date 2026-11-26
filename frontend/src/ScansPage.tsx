import { useState } from "react";
import { listScans, startScan } from "./api";
import { formatDuration, formatScore, formatStart } from "./format";
import { useLoad } from "./usePolling";

export function ScansPage() {
  const scans = useLoad(listScans, "scans", (list) => list.some((s) => s.status === "RUNNING"));
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  async function run() {
    setStarting(true);
    setStartError(null);
    try {
      await startScan();
      scans.reload();
    } catch (e) {
      setStartError((e as Error).message);
    } finally {
      setStarting(false);
    }
  }

  return (
    <section>
      <div className="row">
        <h1>Scans</h1>
        <button onClick={run} disabled={starting}>
          {starting ? "Starting…" : "Run scan"}
        </button>
      </div>
      {startError && <p role="alert" className="error">Could not start a scan: {startError}</p>}
      {scans.loading && !scans.data && <p>Loading scans…</p>}
      {scans.error && (
        <p role="alert" className="error">
          Could not load scans: {scans.error} <button onClick={scans.reload}>Retry</button>
        </p>
      )}
      {scans.data && scans.data.length === 0 && <p>No scans yet. Click “Run scan” to start the first one.</p>}
      {scans.data && scans.data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Scan</th><th>Status</th><th>Started</th><th>Duration</th><th>Score</th>
            </tr>
          </thead>
          <tbody>
            {scans.data.map((s) => (
              <tr key={s.id}>
                <td><a href={`#/scans/${encodeURIComponent(s.id)}`}>{s.id.slice(0, 8)}</a></td>
                <td><span className={`badge ${s.status}`}>{s.status}</span></td>
                <td>{formatStart(s.started_at)}</td>
                <td>{formatDuration(s.started_at, s.finished_at)}</td>
                <td>{formatScore(s.score)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
