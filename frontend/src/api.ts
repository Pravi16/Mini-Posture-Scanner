export type Status = "PASS" | "FAIL" | "CANNOT_SCAN";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type ScanStatus = "RUNNING" | "COMPLETED" | "FAILED";
export type Counts = Record<Status, number>;

export interface ScanSummary {
  id: string;
  status: ScanStatus;
  started_at: string;
  finished_at: string | null;
  account_ids: string[];
  counts: Counts;
  score: number | null;
}

export interface AccountScore {
  account_id: string;
  provider: string | null;
  counts: Counts;
  score: number | null;
}

export interface ScanDetail extends ScanSummary {
  error: string | null;
  fail_by_severity: Record<Severity, number>;
  accounts: AccountScore[];
}

export interface Finding {
  id: number;
  scan_id: string;
  check_id: string;
  title: string;
  provider: string;
  account_id: string;
  region: string | null;
  resource_id: string | null;
  status: Status;
  severity: Severity;
  details: string;
}

export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingFilters {
  status: string;
  severity: string;
  provider: string;
  account_id: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new Error("Cannot reach the API. Is it running?");
  }
  if (!res.ok) {
    throw new Error(res.status === 404 ? "Not found" : `The API returned an error (HTTP ${res.status})`);
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new Error("The API sent an unreadable response");
  }
}

export const listScans = () => request<ScanSummary[]>("/api/scans");
export const startScan = () => request<ScanSummary>("/api/scans", { method: "POST" });
export const getScan = (id: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`);

export const getFindings = (id: string, filters: FindingFilters, page: number) => {
  const params = new URLSearchParams({ page: String(page), page_size: "25" });
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
  return request<FindingsPage>(`/api/scans/${encodeURIComponent(id)}/findings?${params}`);
};
