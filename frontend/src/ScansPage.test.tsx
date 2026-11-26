import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScansPage } from "./ScansPage";
import { HttpStatus, mockFetch, summary } from "./testUtils";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("ScansPage", () => {
  it("lists scans with status, local start time, duration and score (N/A when null)", async () => {
    mockFetch(() => [
      summary({ id: "aaaaaaaa11112222" }),
      summary({ id: "bbbbbbbb33334444", score: null, status: "FAILED", finished_at: "2026-10-01T10:00:01.500Z" }),
    ]);
    render(<ScansPage />);
    expect(screen.getByText("Loading scans…")).toBeInTheDocument();
    expect(await screen.findByText("aaaaaaaa")).toBeInTheDocument();
    const rows = screen.getAllByRole("row");
    expect(rows).toHaveLength(3); // header + 2 scans
    expect(rows[1]).toHaveTextContent("COMPLETED");
    expect(rows[1]).toHaveTextContent(new Date("2026-10-01T10:00:00.000Z").toLocaleString()); // viewer's time zone
    expect(rows[1]).toHaveTextContent("3.0 s");
    expect(rows[1]).toHaveTextContent("60.0");
    expect(rows[2]).toHaveTextContent("FAILED");
    expect(rows[2]).toHaveTextContent("N/A");
    expect(screen.getByRole("link", { name: "aaaaaaaa" })).toHaveAttribute("href", "#/scans/aaaaaaaa11112222");
  });

  it("shows an empty state", async () => {
    mockFetch(() => []);
    render(<ScansPage />);
    expect(await screen.findByText(/No scans yet/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows an error with a working Retry when the API is down", async () => {
    let down = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        if (down) throw new TypeError("network");
        return { ok: true, status: 200, json: async () => [summary()] } as Response;
      }),
    );
    render(<ScansPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Cannot reach the API");
    down = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("aaaaaaaa")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows an error for a non-JSON error response (e.g. the proxy answering 502)", async () => {
    mockFetch(() => new HttpStatus(502));
    render(<ScansPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("HTTP 502");
  });

  it("Run scan posts to the API and the new scan appears", async () => {
    let scans = [summary({ id: "old00000" })];
    const fetchMock = mockFetch((_url, init) => {
      if (init?.method === "POST") {
        scans = [summary({ id: "new00000", status: "RUNNING", finished_at: null, score: null }), ...scans];
        return scans[0];
      }
      return scans;
    });
    render(<ScansPage />);
    await screen.findByText("old00000");
    await userEvent.click(screen.getByRole("button", { name: "Run scan" }));
    expect(await screen.findByText("new00000")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/scans", { method: "POST" });
    expect(screen.getByText("running…")).toBeInTheDocument();
  });

  it("keeps updating a RUNNING scan until it finishes, then stops polling", async () => {
    vi.useFakeTimers();
    let status: "RUNNING" | "COMPLETED" = "RUNNING";
    const fetchMock = mockFetch(() => [
      status === "RUNNING"
        ? summary({ status, finished_at: null, score: null })
        : summary({ status, score: 60 }),
    ]);
    render(<ScansPage />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(screen.getByText("RUNNING")).toBeInTheDocument();
    status = "COMPLETED";
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1600);
    });
    expect(screen.getByText("COMPLETED")).toBeInTheDocument();
    expect(screen.getByText("60.0")).toBeInTheDocument();
    const calls = fetchMock.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(fetchMock.mock.calls.length).toBe(calls); // finished: no more polling
  });
});
