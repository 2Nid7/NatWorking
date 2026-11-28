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
    });

    fireEvent.click(screen.getByRole("button", { name: "Pause 5 Min" }));

    await waitFor(() => {
      expect(toggleSpy).toHaveBeenCalledWith({
        enabled: false,
        duration_seconds: 300,
      });
      expect(screen.getByText("Paused / Disabled")).toBeInTheDocument();
    });
  });
});
