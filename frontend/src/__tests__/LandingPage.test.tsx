import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import * as authApi from "../api/authApi";
import * as dnsApi from "../api/dnsApi";
import * as healthApi from "../api/healthApi";

describe("LANShield Auth and Dashboard", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("redirects unauthenticated visitors to login and signs in to dashboard", async () => {
    vi.spyOn(authApi, "refreshSession").mockRejectedValue(new Error("No session"));
    const loginSpy = vi.spyOn(authApi, "login").mockResolvedValue({
      access_token: "jwt-token-123",
      token_type: "bearer",
      expires_in_minutes: 30,
      user: {
        id: "user-1",
        username: "admin",
        email: null,
        role: "admin",
        is_active: true,
        created_at: "2026-11-28T16:00:00Z",
        last_login_at: null,
      },
    });

    vi.spyOn(healthApi, "fetchHealthStatus").mockResolvedValue({
      status: "ok",
      service: "LANShield",
      environment: "development",
      database: "connected",
      pihole_integration: "connected",
      timestamp: "2026-11-28T16:00:00Z",
    });

    vi.spyOn(dnsApi, "fetchDnsStatus").mockResolvedValue({
      enabled: true,
      status: "enabled",
      timer_seconds: null,
      total_queries: 42,
      blocked_queries: 10,
      percent_blocked: 23.8,
      domains_being_blocked: 81677,
      active_clients: 2,
    });

    const domainRulesSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValueOnce({
        rules: [
          {
            domain: "ads.banner.test",
            rule_type: "deny",
            kind: "exact",
            comment: "Blocked banner",
            enabled: true,
          },
        ],
      })
      .mockResolvedValueOnce({
        rules: [
          {
            domain: "ads.banner.test",
            rule_type: "deny",
            kind: "exact",
            comment: "Blocked banner",
            enabled: true,
          },
          {
            domain: "telemetry.example.com",
            rule_type: "deny",
            kind: "exact",
            comment: null,
            enabled: true,
          },
        ],
      });

    const addDomainRuleSpy = vi.spyOn(dnsApi, "addDomainRule").mockResolvedValue({
      domain: "telemetry.example.com",
      rule_type: "deny",
      kind: "exact",
      comment: null,
      enabled: true,
    });

    const filterListsSpy = vi.spyOn(dnsApi, "fetchFilterLists").mockResolvedValue({
      lists: [
        {
          id: 1,
          address: "https://hosts.example.test/block.txt",
          type: "block",
          comment: "Dashboard test list",
          groups: [0],
          enabled: true,
        },
      ],
    });

    const statsSpy = vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue({
      total_queries: 42,
      blocked_queries: 10,
      allowed_queries: 32,
      forwarded_queries: 20,
      cached_queries: 12,
      percent_blocked: 23.8,
      unique_domains: 18,
      domains_being_blocked: 81677,
      active_clients: 2,
      blocking_enabled: true,
    });

    const topDomainsSpy = vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue({
      permitted: [{ domain: "docs.example.com", count: 19 }],
      blocked: [{ domain: "tracker.example.com", count: 7 }],
      limit: 10,
    });

    const topClientsSpy = vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue({
      total_clients: [{ ip: "192.168.1.50", name: "living-room-tv", count: 28 }],
      blocked_clients: [{ ip: "192.168.1.50", name: "living-room-tv", count: 7 }],
      limit: 10,
    });

    const queriesSpy = vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue({
      queries: [
        {
          query_id: 1,
          timestamp: "2026-12-06T12:00:00Z",
          domain: "telemetry.example.com",
          query_type: "A",
          status: "GRAVITY",
          client_ip: "192.168.1.50",
          client_name: "living-room-tv",
          reply_type: "NULL",
        },
      ],
      total_records: 1,
      filtered_records: 1,
      limit: 50,
      offset: 0,
      cursor: 1,
      earliest_timestamp: "2026-12-06T11:00:00Z",
    });

    const toggleSpy = vi.spyOn(dnsApi, "toggleDnsBlocking").mockResolvedValue({
      enabled: false,
      status: "disabled",
      timer_seconds: 300,
      total_queries: 42,
      blocked_queries: 10,
      percent_blocked: 23.8,
      domains_being_blocked: 81677,
      active_clients: 2,
    });

    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Sign in to LANShield" })
      ).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "admin" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "secret" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(loginSpy).toHaveBeenCalledWith({
        username: "admin",
        password: "secret",
      });
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
      expect(screen.getByText("81,677")).toBeInTheDocument();
      expect(screen.getByText("ads.banner.test")).toBeInTheDocument();
      expect(
        screen.getByText("https://hosts.example.test/block.txt")
      ).toBeInTheDocument();
      expect(screen.getByText("docs.example.com")).toBeInTheDocument();
      expect(screen.getByText("telemetry.example.com")).toBeInTheDocument();
    });

    const domainRulesCallsBeforeToggle = domainRulesSpy.mock.calls.length;
    const filterListsCallsBeforeToggle = filterListsSpy.mock.calls.length;
    const statsCallsBeforeToggle = statsSpy.mock.calls.length;
    const topDomainsCallsBeforeToggle = topDomainsSpy.mock.calls.length;
    const topClientsCallsBeforeToggle = topClientsSpy.mock.calls.length;
    const queryCallsBeforeToggle = queriesSpy.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Pause 5 Min" }));

    await waitFor(() => {
      expect(toggleSpy).toHaveBeenCalledWith({
        enabled: false,
        duration_seconds: 300,
      });
      expect(screen.getByText("Paused / Disabled")).toBeInTheDocument();
    });
    expect(domainRulesSpy.mock.calls.length).toBe(domainRulesCallsBeforeToggle);
    expect(filterListsSpy.mock.calls.length).toBe(filterListsCallsBeforeToggle);
    expect(statsSpy.mock.calls.length).toBe(statsCallsBeforeToggle);
    expect(topDomainsSpy.mock.calls.length).toBe(topDomainsCallsBeforeToggle);
    expect(topClientsSpy.mock.calls.length).toBe(topClientsCallsBeforeToggle);
    expect(queriesSpy.mock.calls.length).toBe(queryCallsBeforeToggle);

    // Quick-blocking a domain from query logs notifies DnsDomainRulesSection to refresh
    fireEvent.click(
      screen.getByRole("button", { name: "Block telemetry.example.com" })
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Confirm block telemetry.example.com",
      })
    );

    await waitFor(() => {
      expect(addDomainRuleSpy).toHaveBeenCalledWith("block", {
        domain: "telemetry.example.com",
      });
      expect(domainRulesSpy).toHaveBeenCalledTimes(2);
      expect(screen.getAllByText("telemetry.example.com").length).toBeGreaterThanOrEqual(2);
    });
  });
});
