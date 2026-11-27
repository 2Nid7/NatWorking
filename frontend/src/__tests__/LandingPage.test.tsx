import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import * as dnsApi from "../api/dnsApi";
import * as healthApi from "../api/healthApi";

describe("LandingPage", () => {
  it("renders live health, Pi-hole metrics, and toggles DNS filtering", async () => {
    vi.spyOn(healthApi, "fetchHealthStatus").mockResolvedValue({
      status: "ok",
      service: "LANShield",
      environment: "development",
      database: "connected",
      pihole_integration: "connected",
      timestamp: "2026-11-27T17:10:00Z",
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

    expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("OK")).toBeInTheDocument();
      expect(screen.getByText("Active")).toBeInTheDocument();
      expect(screen.getByText("81,677")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Pause 5 Min" }));

    await waitFor(() => {
      expect(toggleSpy).toHaveBeenCalledWith({
        enabled: false,
        duration_seconds: 300,
      });
      expect(screen.getByText("Paused / Disabled")).toBeInTheDocument();
      expect(screen.getByText("DNS filtering paused for 5 minutes.")).toBeInTheDocument();
    });
  });
});
