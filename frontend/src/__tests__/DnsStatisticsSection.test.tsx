import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as dnsApi from "../api/dnsApi";
import { DnsStatisticsSection } from "../components/DnsStatisticsSection";
import type {
  DNSStatsResponse,
  DNSTopClientsResponse,
  DNSTopDomainsResponse,
} from "../types/dns";

function makeStats(overrides: Partial<DNSStatsResponse> = {}): DNSStatsResponse {
  return {
    total_queries: 1200,
    blocked_queries: 300,
    allowed_queries: 900,
    forwarded_queries: 650,
    cached_queries: 250,
    percent_blocked: 25.0,
    unique_domains: 145,
    domains_being_blocked: 81677,
    active_clients: 8,
    blocking_enabled: true,
    ...overrides,
  };
}

function makeTopDomains(
  overrides: Partial<DNSTopDomainsResponse> = {}
): DNSTopDomainsResponse {
  return {
    permitted: [
      { domain: "api.example.com", count: 420 },
      { domain: "cdn.example.org", count: 195 },
    ],
    blocked: [
      { domain: "ads.tracker.net", count: 180 },
      { domain: "metrics.ads.test", count: 75 },
    ],
    limit: 10,
    ...overrides,
  };
}

function makeTopClients(
  overrides: Partial<DNSTopClientsResponse> = {}
): DNSTopClientsResponse {
  return {
    total_clients: [
      { ip: "192.168.1.44", name: "raspberrypi.lan", count: 589 },
      { ip: "192.168.1.50", name: null, count: 312 },
      { ip: "192.168.1.60", name: "   ", count: 120 },
    ],
    blocked_clients: [
      { ip: "192.168.1.44", name: "raspberrypi.lan", count: 140 },
      { ip: "192.168.1.99", name: "smart-tv.lan", count: 88 },
    ],
    limit: 10,
    ...overrides,
  };
}

describe("DnsStatisticsSection", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows initial loading state and renders summary cards, domain rankings, and formatted clients", async () => {
    let resolveStats!: (value: DNSStatsResponse) => void;
    let resolveDomains!: (value: DNSTopDomainsResponse) => void;
    let resolveClients!: (value: DNSTopClientsResponse) => void;

    const statsSpy = vi.spyOn(dnsApi, "fetchDnsStats").mockReturnValue(
      new Promise<DNSStatsResponse>((resolve) => {
        resolveStats = resolve;
      })
    );
    const domainsSpy = vi.spyOn(dnsApi, "fetchTopDomains").mockReturnValue(
      new Promise<DNSTopDomainsResponse>((resolve) => {
        resolveDomains = resolve;
      })
    );
    const clientsSpy = vi.spyOn(dnsApi, "fetchTopClients").mockReturnValue(
      new Promise<DNSTopClientsResponse>((resolve) => {
        resolveClients = resolve;
      })
    );

    render(<DnsStatisticsSection />);

    expect(screen.getByText("Loading DNS statistics...")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeDisabled();

    resolveStats(makeStats());
    resolveDomains(makeTopDomains());
    resolveClients(makeTopClients());

    await waitFor(() => {
      expect(screen.getByText("Allowed Queries")).toBeInTheDocument();
    });

    expect(statsSpy).toHaveBeenCalledTimes(1);
    expect(domainsSpy).toHaveBeenCalledWith(10);
    expect(clientsSpy).toHaveBeenCalledWith(10);

    // Verify summary card values and contextual subtitles
    expect(screen.getByText("900")).toBeInTheDocument();
    expect(screen.getByText("650 forwarded · 250 cached")).toBeInTheDocument();
    expect(screen.getByText("145")).toBeInTheDocument();
    expect(screen.getByText("81,677 on blocklists")).toBeInTheDocument();
    expect(screen.getByText("650")).toBeInTheDocument();
    expect(screen.getByText("250")).toBeInTheDocument();
    expect(screen.getAllByText("Of 1,200 total queries")).toHaveLength(2);

    // Verify top permitted & blocked domains
    expect(screen.getByText("api.example.com")).toBeInTheDocument();
    expect(screen.getByText("420")).toBeInTheDocument();
    expect(screen.getByText("ads.tracker.net")).toBeInTheDocument();
    expect(screen.getByText("180")).toBeInTheDocument();

    // Verify client formatting: named client shows IP below, null/blank names fall back to IP
    const totalClientsHeading = screen.getByRole("heading", {
      name: "Top Clients (Total Queries)",
    });
    const totalClientsPanel = totalClientsHeading.parentElement as HTMLElement;
    expect(within(totalClientsPanel).getByText("raspberrypi.lan")).toBeInTheDocument();
    expect(within(totalClientsPanel).getByText("192.168.1.44")).toBeInTheDocument();
    expect(within(totalClientsPanel).getByText("192.168.1.50")).toBeInTheDocument();
    expect(within(totalClientsPanel).getByText("192.168.1.60")).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Refresh" })).toBeEnabled();
  });

  it("handles empty domain and client rankings cleanly", async () => {
    vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue(
      makeStats({
        total_queries: 0,
        blocked_queries: 0,
        allowed_queries: 0,
        forwarded_queries: 0,
        cached_queries: 0,
        unique_domains: 0,
      })
    );
    vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue(
      makeTopDomains({ permitted: [], blocked: [] })
    );
    vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue(
      makeTopClients({ total_clients: [], blocked_clients: [] })
    );

    render(<DnsStatisticsSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No permitted domain activity recorded yet.")
      ).toBeInTheDocument();
    });
    expect(
      screen.getByText("No blocked domain activity recorded yet.")
    ).toBeInTheDocument();
    expect(
      screen.getByText("No client query activity recorded yet.")
    ).toBeInTheDocument();
    expect(
      screen.getByText("No blocked client activity recorded yet.")
    ).toBeInTheDocument();
  });

  it("keeps successful panels visible when one endpoint fails without showing zeroed fallback cards", async () => {
    vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue(makeStats());
    vi.spyOn(dnsApi, "fetchTopDomains").mockRejectedValue(
      new Error("Pi-hole top domains timed out.")
    );
    vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue(makeTopClients());

    render(<DnsStatisticsSection />);

    await waitFor(() => {
      expect(screen.getByText("Allowed Queries")).toBeInTheDocument();
    });

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Top domains error: Pi-hole top domains timed out."
    );
    expect(screen.queryByText("Top Permitted Domains")).not.toBeInTheDocument();
    expect(screen.getByText("Top Clients (Total Queries)")).toBeInTheDocument();
  });

  it("displays multiple section errors independently when two endpoints fail", async () => {
    vi.spyOn(dnsApi, "fetchDnsStats").mockRejectedValue(
      new Error("Stats endpoint offline.")
    );
    vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue(makeTopDomains());
    vi.spyOn(dnsApi, "fetchTopClients").mockRejectedValue(
      new Error("Top clients endpoint offline.")
    );

    render(<DnsStatisticsSection />);

    await waitFor(() => {
      expect(screen.getByText("Top Permitted Domains")).toBeInTheDocument();
    });

    const alerts = screen.getAllByRole("alert");
    expect(alerts).toHaveLength(2);
    expect(alerts[0]).toHaveTextContent("Summary statistics error: Stats endpoint offline.");
    expect(alerts[1]).toHaveTextContent("Top clients error: Top clients endpoint offline.");
    expect(screen.queryByText("Allowed Queries")).not.toBeInTheDocument();
    expect(screen.queryByText("Top Clients (Total Queries)")).not.toBeInTheDocument();
  });

  it("displays an overall error state when all three endpoints fail", async () => {
    vi.spyOn(dnsApi, "fetchDnsStats").mockRejectedValue(
      new Error("Pi-hole unreachable.")
    );
    vi.spyOn(dnsApi, "fetchTopDomains").mockRejectedValue(
      new Error("Pi-hole unreachable.")
    );
    vi.spyOn(dnsApi, "fetchTopClients").mockRejectedValue(
      new Error("Pi-hole unreachable.")
    );

    render(<DnsStatisticsSection />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Unable to load DNS statistics. Summary, top domains, and top clients requests failed (Pi-hole unreachable.)."
      );
    });
    expect(screen.queryByText("Allowed Queries")).not.toBeInTheDocument();
    expect(screen.queryByText("Top Permitted Domains")).not.toBeInTheDocument();
    expect(screen.queryByText("Top Clients (Total Queries)")).not.toBeInTheDocument();
  });

  it("reloads all endpoints on Refresh, disables button during refresh, and preserves prior data on refresh error", async () => {
    let resolveRefreshStats!: (value: DNSStatsResponse) => void;
    const statsSpy = vi
      .spyOn(dnsApi, "fetchDnsStats")
      .mockResolvedValueOnce(makeStats({ allowed_queries: 900 }))
      .mockImplementationOnce(
        () =>
          new Promise<DNSStatsResponse>((resolve) => {
            resolveRefreshStats = resolve;
          })
      );
    const domainsSpy = vi
      .spyOn(dnsApi, "fetchTopDomains")
      .mockResolvedValueOnce(makeTopDomains())
      .mockRejectedValueOnce(new Error("Temporary timeout"));
    const clientsSpy = vi
      .spyOn(dnsApi, "fetchTopClients")
      .mockResolvedValueOnce(makeTopClients())
      .mockResolvedValueOnce(
        makeTopClients({
          total_clients: [{ ip: "192.168.1.77", name: "desktop.lan", count: 999 }],
        })
      );

    render(<DnsStatisticsSection />);

    await waitFor(() => {
      expect(screen.getByText("900")).toBeInTheDocument();
    });

    const refreshBtn = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(refreshBtn);

    const refreshingBtn = screen.getByRole("button", { name: "Refreshing..." });
    expect(refreshingBtn).toBeDisabled();

    resolveRefreshStats(makeStats({ allowed_queries: 950 }));

    await waitFor(() => {
      expect(screen.getByText("950")).toBeInTheDocument();
    });

    expect(statsSpy).toHaveBeenCalledTimes(2);
    expect(domainsSpy).toHaveBeenCalledTimes(2);
    expect(clientsSpy).toHaveBeenCalledTimes(2);

    // Top domains refresh failed, so error appears AND previously loaded domain stays visible
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Top domains error: Temporary timeout"
    );
    expect(screen.getByText("api.example.com")).toBeInTheDocument();
    // Top clients refresh succeeded with updated data
    expect(screen.getByText("desktop.lan")).toBeInTheDocument();
  });

  it("ignores stale responses from overlapping requests", async () => {
    let resolveFirstStats!: (value: DNSStatsResponse) => void;
    let resolveSecondStats!: (value: DNSStatsResponse) => void;

    vi.spyOn(dnsApi, "fetchDnsStats")
      .mockImplementationOnce(
        () =>
          new Promise<DNSStatsResponse>((resolve) => {
            resolveFirstStats = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<DNSStatsResponse>((resolve) => {
            resolveSecondStats = resolve;
          })
      );

    vi.spyOn(dnsApi, "fetchTopDomains")
      .mockResolvedValueOnce(
        makeTopDomains({ permitted: [{ domain: "stale-domain.test", count: 1 }] })
      )
      .mockResolvedValueOnce(
        makeTopDomains({ permitted: [{ domain: "fresh-domain.test", count: 2 }] })
      );

    vi.spyOn(dnsApi, "fetchTopClients")
      .mockResolvedValueOnce(makeTopClients())
      .mockResolvedValueOnce(makeTopClients());

    // StrictMode invokes useEffect twice on mount, creating two genuinely overlapping requests.
    render(
      <React.StrictMode>
        <DnsStatisticsSection />
      </React.StrictMode>
    );

    resolveSecondStats(makeStats({ allowed_queries: 222 }));

    await waitFor(() => {
      expect(screen.getByText("222")).toBeInTheDocument();
      expect(screen.getByText("fresh-domain.test")).toBeInTheDocument();
    });

    // Resolve the older initial request afterward; it must not overwrite fresher data.
    resolveFirstStats(makeStats({ allowed_queries: 111 }));

    await waitFor(() => {
      expect(screen.getByText("222")).toBeInTheDocument();
      expect(screen.queryByText("111")).not.toBeInTheDocument();
      expect(screen.queryByText("stale-domain.test")).not.toBeInTheDocument();
    });
  });
});
