import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { getAccessToken, setAccessToken } from "../api/client";
import * as authApi from "../api/authApi";
import * as dnsApi from "../api/dnsApi";
import * as healthApi from "../api/healthApi";
import { LandingPage } from "../pages/LandingPage";
import type { DNSStatusResponse } from "../types/dns";
import type { HealthResponse } from "../types/health";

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

  it("redirects back to login cleanly without loops when mid-session token refresh fails", async () => {
    vi.spyOn(authApi, "refreshSession").mockResolvedValueOnce({
      access_token: "initial-jwt",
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
      total_queries: 10,
      blocked_queries: 2,
      percent_blocked: 20,
      domains_being_blocked: 1000,
      active_clients: 1,
    });
    vi.spyOn(dnsApi, "fetchDomainRules").mockResolvedValue({ rules: [] });
    vi.spyOn(dnsApi, "fetchFilterLists").mockResolvedValue({ lists: [] });
    vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue({
      total_queries: 10,
      blocked_queries: 2,
      allowed_queries: 8,
      forwarded_queries: 6,
      cached_queries: 2,
      percent_blocked: 20,
      unique_domains: 4,
      domains_being_blocked: 1000,
      active_clients: 1,
      blocking_enabled: true,
    });
    vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue({
      permitted: [],
      blocked: [],
      limit: 10,
    });
    vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue({
      total_clients: [],
      blocked_clients: [],
      limit: 10,
    });
    vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue({
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    const toggleSpy = vi
      .spyOn(dnsApi, "toggleDnsBlocking")
      .mockImplementationOnce(async () => {
        // Simulate client.ts experiencing a 401 -> failed refresh -> clearing token & calling onSessionExpired
        const fetchMock = vi
          .fn()
          .mockResolvedValueOnce(
            new Response(JSON.stringify({ detail: "Expired" }), {
              status: 401,
              headers: { "Content-Type": "application/json" },
            })
          )
          .mockResolvedValueOnce(
            new Response(JSON.stringify({ detail: "Refresh expired" }), {
              status: 401,
              headers: { "Content-Type": "application/json" },
            })
          );
        vi.stubGlobal("fetch", fetchMock);
        const { apiRequest } = await import("../api/client");
        return apiRequest("/api/v1/dns/toggle", {
          method: "POST",
          body: JSON.stringify({ enabled: false, duration_seconds: 300 }),
        });
      });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });
    expect(getAccessToken()).toBe("initial-jwt");

    fireEvent.click(screen.getByRole("button", { name: "Pause 5 Min" }));

    await waitFor(() => {
      expect(toggleSpy).toHaveBeenCalledTimes(1);
      expect(
        screen.getByRole("heading", { name: "Sign in to LANShield" })
      ).toBeInTheDocument();
    });
    expect(getAccessToken()).toBeNull();
    setAccessToken(null);
  });

  it("enforces dashboard section hierarchy, single initial connectivity fetch, independent refresh, and stale/unmount protection", async () => {
    vi.spyOn(authApi, "refreshSession").mockResolvedValueOnce({
      access_token: "dashboard-jwt",
      token_type: "bearer",
      expires_in_minutes: 30,
      user: {
        id: "user-1",
        username: "admin",
        email: null,
        role: "admin",
        is_active: true,
        created_at: "2026-12-17T10:00:00Z",
        last_login_at: null,
      },
    });

    const healthSpy = vi
      .spyOn(healthApi, "fetchHealthStatus")
      .mockResolvedValueOnce({
        status: "ok",
        service: "LANShield",
        environment: "production",
        database: "connected",
        pihole_integration: "disconnected",
        timestamp: "2026-12-17T10:00:00Z",
      });

    const dnsStatusSpy = vi
      .spyOn(dnsApi, "fetchDnsStatus")
      .mockRejectedValueOnce(new Error("Pi-hole offline"));

    const domainRulesSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValue({ rules: [] });
    const filterListsSpy = vi
      .spyOn(dnsApi, "fetchFilterLists")
      .mockResolvedValue({ lists: [] });
    const statsSpy = vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue({
      total_queries: 0,
      blocked_queries: 0,
      allowed_queries: 0,
      forwarded_queries: 0,
      cached_queries: 0,
      percent_blocked: 0,
      unique_domains: 0,
      domains_being_blocked: 0,
      active_clients: 0,
      blocking_enabled: true,
    });
    const topDomainsSpy = vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue({
      permitted: [],
      blocked: [],
      limit: 10,
    });
    const topClientsSpy = vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue({
      total_clients: [],
      blocked_clients: [],
      limit: 10,
    });
    const queriesSpy = vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue({
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    const { unmount } = render(<App />);

    await waitFor(() => {
      expect(
        screen.getByText(
          "Live Pi-hole status is currently unavailable. Use Refresh to retry."
        )
      ).toBeInTheDocument();
    });

    // Initial mount calls health & status exactly once, removes obsolete roadmap, shows new subtitle
    expect(healthSpy).toHaveBeenCalledTimes(1);
    expect(dnsStatusSpy).toHaveBeenCalledTimes(1);
    expect(
      screen.queryByRole("heading", { name: "Upcoming Architecture Modules" })
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/Monitor and manage network-wide DNS filtering/i)
    ).toBeInTheDocument();

    // Verify finalized dashboard section hierarchy order
    const h2Order = screen
      .getAllByRole("heading", { level: 2 })
      .map((heading) => heading.textContent);
    expect(h2Order).toEqual([
      "System Connectivity",
      "DNS Filtering Control",
      "DNS Activity Statistics",
      "Recent DNS Query Logs",
      "Domain Allowlist & Blocklist",
      "Filter List Subscriptions",
    ]);

    const connectivityRegion = screen.getByRole("region", {
      name: "System Connectivity",
    });

    const statsCallsBefore = statsSpy.mock.calls.length;
    const topDomainsCallsBefore = topDomainsSpy.mock.calls.length;
    const topClientsCallsBefore = topClientsSpy.mock.calls.length;
    const queriesCallsBefore = queriesSpy.mock.calls.length;
    const rulesCallsBefore = domainRulesSpy.mock.calls.length;
    const listsCallsBefore = filterListsSpy.mock.calls.length;

    let resolveRefreshHealth!: (value: HealthResponse) => void;
    let resolveRefreshDns!: (value: DNSStatusResponse) => void;

    healthSpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRefreshHealth = resolve;
        })
    );
    dnsStatusSpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRefreshDns = resolve;
        })
    );

    fireEvent.click(within(connectivityRegion).getByRole("button", { name: "Refresh" }));

    const refreshingBtn = within(connectivityRegion).getByRole("button", {
      name: "Refreshing...",
    });
    expect(refreshingBtn).toBeDisabled();

    resolveRefreshHealth({
      status: "ok",
      service: "LANShield",
      environment: "production",
      database: "connected",
      pihole_integration: "connected",
      timestamp: "2026-12-17T10:01:00Z",
    });
    resolveRefreshDns({
      enabled: true,
      status: "enabled",
      timer_seconds: null,
      total_queries: 77,
      blocked_queries: 11,
      percent_blocked: 14.3,
      domains_being_blocked: 55000,
      active_clients: 3,
    });

    await waitFor(() => {
      expect(screen.getByText("55,000")).toBeInTheDocument();
      expect(
        within(connectivityRegion).getByRole("button", { name: "Refresh" })
      ).toBeEnabled();
    });

    // Connectivity refresh must NOT re-fetch lower dashboard sections
    expect(healthSpy).toHaveBeenCalledTimes(2);
    expect(dnsStatusSpy).toHaveBeenCalledTimes(2);
    expect(statsSpy).toHaveBeenCalledTimes(statsCallsBefore);
    expect(topDomainsSpy).toHaveBeenCalledTimes(topDomainsCallsBefore);
    expect(topClientsSpy).toHaveBeenCalledTimes(topClientsCallsBefore);
    expect(queriesSpy).toHaveBeenCalledTimes(queriesCallsBefore);
    expect(domainRulesSpy).toHaveBeenCalledTimes(rulesCallsBefore);
    expect(filterListsSpy).toHaveBeenCalledTimes(listsCallsBefore);

    // Unmount with an in-flight refresh should not throw or leak state updates
    let resolveUnmountedHealth!: (value: HealthResponse) => void;
    healthSpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveUnmountedHealth = resolve;
        })
    );
    dnsStatusSpy.mockResolvedValueOnce({
      enabled: true,
      status: "enabled",
      timer_seconds: null,
      total_queries: 99,
      blocked_queries: 15,
      percent_blocked: 15.1,
      domains_being_blocked: 99000,
      active_clients: 4,
    });

    fireEvent.click(within(connectivityRegion).getByRole("button", { name: "Refresh" }));
    unmount();
    resolveUnmountedHealth({
      status: "ok",
      service: "LANShield",
      environment: "production",
      database: "connected",
      pihole_integration: "connected",
      timestamp: "2026-12-17T10:02:00Z",
    });

    setAccessToken(null);
  });

  it("ignores stale dashboard connectivity responses when an earlier request resolves after a newer one", async () => {
    let resolveFirstDns!: (value: DNSStatusResponse) => void;
    let resolveSecondDns!: (value: DNSStatusResponse) => void;

    vi.spyOn(healthApi, "fetchHealthStatus").mockResolvedValue({
      status: "ok",
      service: "LANShield",
      environment: "production",
      database: "connected",
      pihole_integration: "connected",
      timestamp: "2026-12-17T10:00:00Z",
    });

    vi.spyOn(dnsApi, "fetchDnsStatus")
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveFirstDns = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveSecondDns = resolve;
          })
      );

    vi.spyOn(dnsApi, "fetchDomainRules").mockResolvedValue({ rules: [] });
    vi.spyOn(dnsApi, "fetchFilterLists").mockResolvedValue({ lists: [] });
    vi.spyOn(dnsApi, "fetchDnsStats").mockResolvedValue({
      total_queries: 0,
      blocked_queries: 0,
      allowed_queries: 0,
      forwarded_queries: 0,
      cached_queries: 0,
      percent_blocked: 0,
      unique_domains: 0,
      domains_being_blocked: 0,
      active_clients: 0,
      blocking_enabled: true,
    });
    vi.spyOn(dnsApi, "fetchTopDomains").mockResolvedValue({
      permitted: [],
      blocked: [],
      limit: 10,
    });
    vi.spyOn(dnsApi, "fetchTopClients").mockResolvedValue({
      total_clients: [],
      blocked_clients: [],
      limit: 10,
    });
    vi.spyOn(dnsApi, "fetchDnsQueries").mockResolvedValue({
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    render(
      <React.StrictMode>
        <MemoryRouter>
          <LandingPage />
        </MemoryRouter>
      </React.StrictMode>
    );

    await waitFor(() => {
      expect(resolveFirstDns).toBeDefined();
      expect(resolveSecondDns).toBeDefined();
    });

    // Newer request resolves first
    resolveSecondDns({
      enabled: true,
      status: "enabled",
      timer_seconds: null,
      total_queries: 20,
      blocked_queries: 5,
      percent_blocked: 25,
      domains_being_blocked: 22222,
      active_clients: 2,
    });

    await waitFor(() => {
      expect(screen.getByText("22,222")).toBeInTheDocument();
    });

    // Stale first request resolves later and must not overwrite newer state
    resolveFirstDns({
      enabled: false,
      status: "disabled",
      timer_seconds: null,
      total_queries: 10,
      blocked_queries: 1,
      percent_blocked: 10,
      domains_being_blocked: 11111,
      active_clients: 1,
    });

    await waitFor(() => {
      expect(screen.getByText("22,222")).toBeInTheDocument();
      expect(screen.queryByText("11,111")).not.toBeInTheDocument();
    });
  });
});
