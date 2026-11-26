import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScanPage } from "./ScanPage";
import { detail, finding, HttpStatus, mockFetch, page } from "./testUtils";

afterEach(() => vi.unstubAllGlobals());

/** Fake API: echoes the requested page number like the real one does. */
const route =
  (items = [finding()], total = items.length) =>
  (url: string) => {
    if (!url.includes("/findings")) return detail();
    return page(items, total, Number(new URL(url, "http://x").searchParams.get("page")));
  };

describe("ScanPage", () => {
  it("shows score, counts, FAIL by severity, per-account scores and findings", async () => {
    mockFetch(route());
    render(<ScanPage id="aaaaaaaa11112222" />);
    expect(await screen.findByLabelText("Overall score")).toHaveTextContent("60.0");
    for (const label of ["PASS", "CANNOT_SCAN"]) expect(screen.getAllByText(label).length).toBeGreaterThan(0);
    const severities = screen.getByRole("heading", { name: "FAIL by severity" }).nextElementSibling as HTMLElement;
    const card = (label: string) => within(severities).getByText(label).querySelector(".big");
    expect(card("CRITICAL")).toHaveTextContent("7");
    expect(card("HIGH")).toHaveTextContent("8");
    expect(card("MEDIUM")).toHaveTextContent("2");
    expect(card("LOW")).toHaveTextContent("1");
    const accountsTable = screen.getByRole("heading", { name: "Score per account" }).nextElementSibling as HTMLElement;
    expect(within(accountsTable).getByRole("row", { name: /123456789012/ })).toHaveTextContent("58.3");
    expect(within(accountsTable).getByRole("row", { name: /empty-account/ })).toHaveTextContent("N/A");
    expect(await screen.findByText(/exposing SSH \(22\)/)).toBeInTheDocument();
    expect(screen.getByText("sg-1")).toBeInTheDocument();
  });

  it("renders untrusted snapshot strings as text, never as HTML", async () => {
    const evil = "<img src=x onerror=alert('untrusted-input')> <script>alert(1)</script>";
    mockFetch(route([finding({ details: evil, resource_id: "<b>bold</b>", region: "<i>x</i>" })]));
    const { container } = render(<ScanPage id="aaaaaaaa11112222" />);
    expect(await screen.findByText(evil)).toBeInTheDocument(); // shown literally
    expect(screen.getByText("<b>bold</b>")).toBeInTheDocument();
    expect(container.querySelector("img, script, b, i")).toBeNull();
  });

  it("filters by status and asks the API with that filter, resetting to page 1", async () => {
    const fetchMock = mockFetch(route([finding()], 60));
    render(<ScanPage id="aaaaaaaa11112222" />);
    await screen.findByText(/exposing SSH/);
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText(/Page 2 of 3/);
    await userEvent.selectOptions(screen.getByLabelText("Status"), "CANNOT_SCAN");
    await screen.findByText(/Page 1 of 3/);
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes("page=2") && !u.includes("status="))).toBe(true);
    const last = urls.filter((u) => u.includes("/findings")).pop()!;
    expect(last).toContain("status=CANNOT_SCAN");
    expect(last).toContain("page=1");
    expect(last).not.toContain("severity="); // empty filters are not sent
  });

  it("paginates in the API's order and disables Previous/Next at the ends", async () => {
    mockFetch(route([finding()], 26));
    render(<ScanPage id="aaaaaaaa11112222" />);
    await screen.findByText(/Page 1 of 2/);
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText(/Page 2 of 2/);
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("shows an empty state when no findings match", async () => {
    mockFetch(route([], 0));
    render(<ScanPage id="aaaaaaaa11112222" />);
    expect(await screen.findByText("No findings match these filters.")).toBeInTheDocument();
  });

  it("shows a not-found error for an unknown scan", async () => {
    mockFetch(() => new HttpStatus(404));
    render(<ScanPage id="nope" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Not found");
  });

  it("shows a FAILED scan's error and an N/A score", async () => {
    mockFetch((url) =>
      url.includes("/findings")
        ? page([], 0)
        : detail({ status: "FAILED", score: null, error: "ValueError: bad snapshot", accounts: [] }),
    );
    render(<ScanPage id="aaaaaaaa11112222" />);
    expect(await screen.findByText(/Scan failed: ValueError: bad snapshot/)).toBeInTheDocument();
    expect(screen.getByLabelText("Overall score")).toHaveTextContent("N/A");
  });
});
