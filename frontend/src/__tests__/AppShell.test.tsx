import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import * as authApi from "../api/authApi";
import { getAccessToken, setAccessToken } from "../api/client";
import * as dnsApi from "../api/dnsApi";
import * as healthApi from "../api/healthApi";

function mockDashboardApis() {
  vi.spyOn(healthApi, "fetchHealthStatus").mockResolvedValue({
    status: "ok",
    service: "LANShield",
    environment: "development",
    database: "connected",
    pihole_integration: "connected",
    timestamp: "2026-12-17T10:00:00Z",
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
}

function mockSessionRestore() {
  return vi.spyOn(authApi, "refreshSession").mockResolvedValueOnce({
    access_token: "shell-jwt-token",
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
}

describe("AppShell navigation, semantics, and logout", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setAccessToken(null);
    window.history.pushState({}, "", "/");
  });

  afterEach(() => {
    setAccessToken(null);
  });

  it("renders shared header, skip link, active nav links, user info, and single main landmark across routes", async () => {
    mockSessionRestore();
    mockDashboardApis();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });

    // Skip-to-content link points cleanly to #main-content
    const skipLink = screen.getByRole("link", { name: "Skip to main content" });
    expect(skipLink).toHaveAttribute("href", "#main-content");

    // Brand link points to /
    const brandLink = screen.getByRole("link", { name: "LANShield" });
    expect(brandLink).toHaveAttribute("href", "/");

    // Primary navigation and active state on Dashboard
    const primaryNav = screen.getByRole("navigation", { name: "Primary" });
    expect(primaryNav).toBeInTheDocument();

    const dashboardLink = screen.getByRole("link", { name: "Dashboard" });
    const accountLink = screen.getByRole("link", { name: "Account" });
    expect(dashboardLink).toHaveAttribute("aria-current", "page");
    expect(accountLink).not.toHaveAttribute("aria-current", "page");

    // User bar displays active user from AuthContext
    expect(screen.getByText(/Signed in as/i)).toHaveTextContent(
      "Signed in as admin (admin)"
    );

    // Exactly one main landmark exists
    const mainsOnDashboard = screen.getAllByRole("main");
    expect(mainsOnDashboard).toHaveLength(1);
    expect(mainsOnDashboard[0]).toHaveAttribute("id", "main-content");

    // Navigate to Account and verify active aria-current flips without duplicate main landmarks
    fireEvent.click(accountLink);
    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Account Settings" })
      ).toBeInTheDocument();
    });

    expect(screen.getByRole("link", { name: "Account" })).toHaveAttribute(
      "aria-current",
      "page"
    );
    expect(screen.getByRole("link", { name: "Dashboard" })).not.toHaveAttribute(
      "aria-current",
      "page"
    );
    expect(screen.getAllByRole("main")).toHaveLength(1);

    // Navigate back to Dashboard via Dashboard link
    fireEvent.click(screen.getByRole("link", { name: "Dashboard" }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: "Dashboard" })).toHaveAttribute(
      "aria-current",
      "page"
    );
  });

  it("invokes AuthContext logout from AppShell and hides shell chrome on /login", async () => {
    mockSessionRestore();
    mockDashboardApis();
    const logoutSpy = vi
      .spyOn(authApi, "logout")
      .mockResolvedValueOnce({ message: "Logged out successfully." });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });
    expect(getAccessToken()).toBe("shell-jwt-token");

    fireEvent.click(screen.getByRole("button", { name: "Logout" }));

    await waitFor(() => {
      expect(logoutSpy).toHaveBeenCalledTimes(1);
      expect(
        screen.getByRole("heading", { name: "Sign in to LANShield" })
      ).toBeInTheDocument();
    });

    expect(getAccessToken()).toBeNull();
    expect(
      screen.queryByRole("navigation", { name: "Primary" })
    ).not.toBeInTheDocument();
  });
});
