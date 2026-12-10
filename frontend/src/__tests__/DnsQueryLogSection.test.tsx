import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as dnsApi from "../api/dnsApi";
import { DnsQueryLogSection } from "../components/DnsQueryLogSection";
import type { DNSQueryEntry, DNSQueryListResponse, DomainRule } from "../types/dns";

function makeQuery(overrides: Partial<DNSQueryEntry> = {}): DNSQueryEntry {
  return {
    query_id: 1,
    timestamp: "2026-12-06T12:00:00Z",
    domain: "example.com",
    query_type: "A",
    status: "FORWARDED",
    client_ip: "192.168.1.50",
    client_name: "laptop.lan",
    reply_type: "IP",
    ...overrides,
  };
}

function makePage(
  overrides: Partial<DNSQueryListResponse> = {}
): DNSQueryListResponse {
  return {
    queries: [makeQuery()],
    total_records: 1,
    filtered_records: 1,
    limit: 50,
    offset: 0,
    cursor: null,
    earliest_timestamp: null,
    ...overrides,
  };
}

describe("DnsQueryLogSection", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows initial loading state, renders raw query table without attribution, and classifies statuses", async () => {
    let resolveInitial!: (value: DNSQueryListResponse) => void;
    const pendingPromise = new Promise<DNSQueryListResponse>((resolve) => {
      resolveInitial = resolve;
    });
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDnsQueries")
      .mockReturnValue(pendingPromise);

    render(<DnsQueryLogSection />);
    expect(screen.getByText("Loading recent DNS queries...")).toBeInTheDocument();

    resolveInitial(
      makePage({
        total_records: 3,
        filtered_records: 3,
        queries: [
          makeQuery({
            query_id: 101,
            domain: "ads.tracker.test",
            query_type: "A",
            status: "GRAVITY",
            client_ip: "192.168.1.25",
            client_name: "phone.lan",
          }),
          makeQuery({
            query_id: 102,
            domain: "api.service.test",
            query_type: "AAAA",
            status: "CACHE",
            client_ip: "192.168.1.30",
            client_name: null,
          }),
          makeQuery({
            query_id: 103,
            domain: "mystery.test",
            query_type: "TXT",
            status: "RETRY_CUSTOM",
            client_ip: null,
            client_name: null,
          }),
        ],
      })
    );

    await waitFor(() => {
      expect(screen.getByText("ads.tracker.test")).toBeInTheDocument();
    });

    expect(fetchSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        limit: 50,
        offset: 0,
        include_attribution: false,
      })
    );

    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);

    // Row 0: blocked raw status + client_name + client_ip
    expect(within(rows[0]).getByText("Blocked")).toBeInTheDocument();
    expect(within(rows[0]).getByText("GRAVITY")).toBeInTheDocument();
    expect(within(rows[0]).getByText("phone.lan")).toBeInTheDocument();
    expect(within(rows[0]).getByText("192.168.1.25")).toBeInTheDocument();

    // Row 1: allowed raw status + IP-only client fallback
    expect(within(rows[1]).getByText("Allowed")).toBeInTheDocument();
    expect(within(rows[1]).getByText("CACHE")).toBeInTheDocument();
    expect(within(rows[1]).getByText("192.168.1.30")).toBeInTheDocument();

    // Row 2: unrecognized status rendered clearly without Allowed/Blocked label + missing client fallback
    expect(within(rows[2]).getByText("RETRY_CUSTOM")).toBeInTheDocument();
    expect(within(rows[2]).queryByText("Allowed")).not.toBeInTheDocument();
    expect(within(rows[2]).queryByText("Blocked")).not.toBeInTheDocument();
    expect(within(rows[2]).getByText("Unknown client")).toBeInTheDocument();

    expect(screen.getByText("Showing 1–3 of 3 queries")).toBeInTheDocument();
  });

  it("displays attributed device name and IP when device metadata is present", async () => {
    vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue({
      queries: [
        {
          ...makeQuery({
            query_id: 201,
            domain: "stream.tv.test",
            client_ip: "192.168.1.50",
            client_name: "raw-hostname.lan",
          }),
          attribution_status: "attributed",
          attribution_reason: "matched_ip_ownership_window",
          matched_ip: "192.168.1.50",
          device: {
            id: "dev-1",
            name: "Living Room TV",
            hostname: "tv.lan",
            device_type: "smart_tv",
            status: "active",
          },
          candidate_device_ids: [],
        },
      ],
      total_records: 1,
      filtered_records: 1,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    render(<DnsQueryLogSection />);

    await waitFor(() => {
      expect(screen.getByText("Living Room TV")).toBeInTheDocument();
    });
    expect(screen.getByText("192.168.1.50")).toBeInTheDocument();
  });

  it("supports offset pagination with page-1 cursor pinning and clears cursor on refresh or filter change", async () => {
    const page1Queries = Array.from({ length: 50 }, (_, idx) =>
      makeQuery({ query_id: 1000 - idx, domain: `host-${idx}.example` })
    );
    const page2Queries = Array.from({ length: 30 }, (_, idx) =>
      makeQuery({ query_id: 950 - idx, domain: `host-${50 + idx}.example` })
    );

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDnsQueries")
      .mockResolvedValueOnce(
        makePage({
          queries: page1Queries,
          total_records: 80,
          filtered_records: 80,
          limit: 50,
          offset: 0,
          cursor: 500,
        })
      )
      .mockResolvedValueOnce(
        makePage({
          queries: page2Queries,
          total_records: 80,
          filtered_records: 80,
          limit: 50,
          offset: 50,
          cursor: 499,
        })
      )
      .mockResolvedValueOnce(
        makePage({
          queries: page1Queries,
          total_records: 80,
          filtered_records: 80,
          limit: 50,
          offset: 0,
          cursor: 500,
        })
      )
      .mockResolvedValueOnce(
        makePage({
          queries: page1Queries,
          total_records: 85,
          filtered_records: 85,
          limit: 50,
          offset: 0,
          cursor: 510,
        })
      );

    render(<DnsQueryLogSection />);

    await waitFor(() => {
      expect(screen.getByText("Showing 1–50 of 80 queries")).toBeInTheDocument();
    });

    const prevBtn = screen.getByRole("button", { name: "Previous" });
    const nextBtn = screen.getByRole("button", { name: "Next" });
    expect(prevBtn).toBeDisabled();
    expect(nextBtn).toBeEnabled();

    // Go to page 2 -> sends offset=50 and pinned cursor=500
    fireEvent.click(nextBtn);
    await waitFor(() => {
      expect(screen.getByText("Showing 51–80 of 80 queries")).toBeInTheDocument();
    });
    expect(fetchSpy).toHaveBeenNthCalledWith(2, {
      limit: 50,
      offset: 50,
      domain: undefined,
      status: undefined,
      client_ip: undefined,
      cursor: 500,
      include_attribution: false,
    });
    expect(prevBtn).toBeEnabled();
    expect(nextBtn).toBeDisabled();

    // Go back to page 1 -> sends offset=0 and still preserves pinned cursor=500
    fireEvent.click(prevBtn);
    await waitFor(() => {
      expect(screen.getByText("Showing 1–50 of 80 queries")).toBeInTheDocument();
    });
    expect(fetchSpy).toHaveBeenNthCalledWith(3, {
      limit: 50,
      offset: 0,
      domain: undefined,
      status: undefined,
      client_ip: undefined,
      cursor: 500,
      include_attribution: false,
    });

    // Click Refresh -> resets offset=0 and clears pinned cursor (cursor: undefined)
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(screen.getByText("Showing 1–50 of 85 queries")).toBeInTheDocument();
    });
    expect(fetchSpy).toHaveBeenNthCalledWith(4, {
      limit: 50,
      offset: 0,
      domain: undefined,
      status: undefined,
      client_ip: undefined,
      cursor: undefined,
      include_attribution: false,
    });
  });

  it("applies domain, real Pi-hole status, and client_ip filters and handles filtered-empty and clear", async () => {
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDnsQueries")
      .mockResolvedValueOnce(
        makePage({
          queries: [makeQuery({ domain: "initial.example" })],
          total_records: 10,
          filtered_records: 10,
          cursor: 700,
        })
      )
      .mockResolvedValueOnce(
        makePage({
          queries: [],
          total_records: 10,
          filtered_records: 0,
          cursor: 701,
        })
      )
      .mockResolvedValueOnce(
        makePage({
          queries: [makeQuery({ domain: "initial.example" })],
          total_records: 10,
          filtered_records: 10,
          cursor: 705,
        })
      );

    render(<DnsQueryLogSection />);

    await waitFor(() => {
      expect(screen.getByText("initial.example")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Domain"), {
      target: { value: "  tracker.example  " },
    });
    fireEvent.change(screen.getByLabelText("Status"), {
      target: { value: "GRAVITY" },
    });
    fireEvent.change(screen.getByLabelText("Client IP"), {
      target: { value: "  192.168.1.99  " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Filters" }));

    await waitFor(() => {
      expect(
        screen.getByText("No DNS queries match the current filters.")
      ).toBeInTheDocument();
    });

    expect(fetchSpy).toHaveBeenNthCalledWith(2, {
      limit: 50,
      offset: 0,
      domain: "tracker.example",
      status: "GRAVITY",
      client_ip: "192.168.1.99",
      cursor: undefined,
      include_attribution: false,
    });

    fireEvent.click(screen.getByRole("button", { name: "Clear Filters" }));

    await waitFor(() => {
      expect(screen.getByText("initial.example")).toBeInTheDocument();
    });

    expect(fetchSpy).toHaveBeenNthCalledWith(3, {
      limit: 50,
      offset: 0,
      domain: undefined,
      status: undefined,
      client_ip: undefined,
      cursor: undefined,
      include_attribution: false,
    });
    expect(screen.getByLabelText("Domain")).toHaveValue("");
    expect(screen.getByLabelText("Status")).toHaveValue("");
    expect(screen.getByLabelText("Client IP")).toHaveValue("");
  });

  it("renders empty state when unfiltered queries list is empty and error state on failure", async () => {
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDnsQueries")
      .mockResolvedValueOnce(
        makePage({
          queries: [],
          total_records: 0,
          filtered_records: 0,
        })
      )
      .mockRejectedValueOnce(new Error("Pi-hole DNS engine API is currently unreachable."));

    render(<DnsQueryLogSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No recent DNS queries recorded yet.")
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "DNS query log error: Pi-hole DNS engine API is currently unreachable."
      );
    });
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("ignores stale responses from overlapping requests", async () => {
    let resolveFirst!: (value: DNSQueryListResponse) => void;
    let resolveSecond!: (value: DNSQueryListResponse) => void;

    vi.spyOn(dnsApi, "fetchDnsQueries")
      .mockImplementationOnce(
        () =>
          new Promise<DNSQueryListResponse>((resolve) => {
            resolveFirst = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<DNSQueryListResponse>((resolve) => {
            resolveSecond = resolve;
          })
      );

    render(<DnsQueryLogSection />);

    // Issue a second request via Apply Filters before the first resolves
    fireEvent.change(screen.getByLabelText("Domain"), {
      target: { value: "fresh.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply Filters" }));

    resolveSecond(
      makePage({
        queries: [makeQuery({ query_id: 2, domain: "fresh.example" })],
      })
    );

    await waitFor(() => {
      expect(screen.getByText("fresh.example")).toBeInTheDocument();
    });

    // Now resolve the older request; it must not overwrite "fresh.example"
    resolveFirst(
      makePage({
        queries: [makeQuery({ query_id: 1, domain: "stale.example" })],
      })
    );

    await waitFor(() => {
      expect(screen.getByText("fresh.example")).toBeInTheDocument();
      expect(screen.queryByText("stale.example")).not.toBeInTheDocument();
    });
  });

  it("supports quick Block and Allow actions with confirmation, duplicate guard, and parent callback", async () => {
    let resolveBlock!: (value: DomainRule) => void;
    const onDomainRuleChanged = vi.fn();

    vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue(
      makePage({
        total_records: 3,
        filtered_records: 3,
        queries: [
          makeQuery({ query_id: 1, domain: "tracker.example.net", status: "FORWARDED" }),
          makeQuery({ query_id: 2, domain: "safe.example.org", status: "GRAVITY" }),
          makeQuery({ query_id: 3, domain: "unknown", status: "UNKNOWN" }),
        ],
      })
    );

    const addRuleSpy = vi
      .spyOn(dnsApi, "addDomainRule")
      .mockImplementationOnce(
        () =>
          new Promise<DomainRule>((resolve) => {
            resolveBlock = resolve;
          })
      )
      .mockResolvedValueOnce({
        domain: "safe.example.org",
        rule_type: "allow",
        kind: "exact",
        comment: null,
        enabled: true,
      });

    render(<DnsQueryLogSection onDomainRuleChanged={onDomainRuleChanged} />);

    await waitFor(() => {
      expect(screen.getByText("tracker.example.net")).toBeInTheDocument();
    });

    // Invalid/placeholder domain does not expose Block/Allow controls
    const unknownRow = screen.getByText("unknown").closest("tr") as HTMLElement;
    expect(within(unknownRow).queryByRole("button", { name: /^Block/ })).not.toBeInTheDocument();

    // Cancel quick Block -> no API call, no parent callback
    fireEvent.click(screen.getByRole("button", { name: "Block tracker.example.net" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Cancel block tracker.example.net" })
    );
    expect(addRuleSpy).not.toHaveBeenCalled();
    expect(onDomainRuleChanged).not.toHaveBeenCalled();

    // Confirm quick Block + guard duplicate click while running
    fireEvent.click(screen.getByRole("button", { name: "Block tracker.example.net" }));
    const confirmBlockBtn = screen.getByRole("button", {
      name: "Confirm block tracker.example.net",
    });
    fireEvent.click(confirmBlockBtn);
    expect(confirmBlockBtn).toBeDisabled();
    expect(confirmBlockBtn).toHaveTextContent("Saving...");
    fireEvent.click(confirmBlockBtn);

    expect(addRuleSpy).toHaveBeenCalledTimes(1);
    expect(addRuleSpy).toHaveBeenCalledWith("block", {
      domain: "tracker.example.net",
    });

    resolveBlock({
      domain: "tracker.example.net",
      rule_type: "deny",
      kind: "exact",
      comment: null,
      enabled: true,
    });

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added "tracker.example.net" to the blocklist.'
      );
    });
    expect(onDomainRuleChanged).toHaveBeenCalledTimes(1);

    // Confirm quick Allow -> calls allow endpoint and notifies parent
    fireEvent.click(screen.getByRole("button", { name: "Allow safe.example.org" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Confirm allow safe.example.org" })
    );

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added "safe.example.org" to the allowlist.'
      );
    });
    expect(addRuleSpy).toHaveBeenNthCalledWith(2, "allow", {
      domain: "safe.example.org",
    });
    expect(onDomainRuleChanged).toHaveBeenCalledTimes(2);
  });

  it("displays ApiError and does not notify parent when a quick action fails", async () => {
    const onDomainRuleChanged = vi.fn();

    vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue(
      makePage({
        queries: [makeQuery({ query_id: 1, domain: "fail.example.test" })],
      })
    );
    vi.spyOn(dnsApi, "addDomainRule").mockRejectedValueOnce(
      new ApiError(502, "Pi-hole domain POST /api/domains/deny/exact failed: Already exists")
    );

    render(<DnsQueryLogSection onDomainRuleChanged={onDomainRuleChanged} />);

    await waitFor(() => {
      expect(screen.getByText("fail.example.test")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Block fail.example.test" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Confirm block fail.example.test" })
    );

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Quick rule error: Pi-hole domain POST /api/domains/deny/exact failed: Already exists"
      );
    });
    expect(onDomainRuleChanged).not.toHaveBeenCalled();
    expect(screen.getByText("fail.example.test")).toBeInTheDocument();
  });
});
