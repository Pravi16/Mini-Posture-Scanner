import { vi } from "vitest";
import type { Counts, Finding, FindingsPage, ScanDetail, ScanSummary } from "./api";

export const counts = (PASS: number, FAIL: number, CANNOT_SCAN: number): Counts => ({ PASS, FAIL, CANNOT_SCAN });

export const summary = (over: Partial<ScanSummary> = {}): ScanSummary => ({
  id: "aaaaaaaa11112222",
  status: "COMPLETED",
  started_at: "2026-10-01T10:00:00.000Z",
  finished_at: "2026-10-01T10:00:03.000Z",
  account_ids: ["123"],
  counts: counts(27, 18, 4),
  score: 60,
  ...over,
});

export const detail = (over: Partial<ScanDetail> = {}): ScanDetail => ({
  ...summary(),
  error: null,
  fail_by_severity: { CRITICAL: 7, HIGH: 8, MEDIUM: 2, LOW: 1 },
  accounts: [
    { account_id: "123456789012", provider: "aws", counts: counts(14, 10, 0), score: 58.3 },
    { account_id: "empty-account", provider: null, counts: counts(0, 0, 0), score: null },
  ],
  ...over,
});

export const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 1,
  scan_id: "aaaaaaaa11112222",
  check_id: "AWS-EC2-01",
  title: "Security group doesn't expose SSH or RDP to the internet",
  provider: "aws",
  account_id: "123456789012",
  region: "us-east-1",
  resource_id: "sg-1",
  status: "FAIL",
  severity: "CRITICAL",
  details: "Ingress rule allows tcp/22 from 0.0.0.0/0, exposing SSH (22)",
  ...over,
});

export const page = (items: Finding[], total = items.length, pageNo = 1): FindingsPage => ({
  items,
  total,
  page: pageNo,
  page_size: 25,
});

type Handler = (url: string, init?: RequestInit) => unknown;

/** A failed HTTP response (the body is never read for non-2xx). */
export class HttpStatus {
  constructor(public status: number) {}
}

const reply = (body: unknown): Response =>
  body instanceof HttpStatus
    ? ({ ok: false, status: body.status, json: async () => ({}) } as Response)
    : ({ ok: true, status: 200, json: async () => body } as Response);

/** Replace fetch with a handler returning JSON bodies (or `new HttpStatus(n)` for errors). Fully microtask-driven. */
export function mockFetch(handler: Handler) {
  const fn = vi.fn(async (url: string, init?: RequestInit) => reply(handler(url, init)));
  vi.stubGlobal("fetch", fn);
  return fn;
}
