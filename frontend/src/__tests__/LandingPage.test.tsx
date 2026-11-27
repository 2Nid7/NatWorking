import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import * as healthApi from "../api/healthApi";

describe("LandingPage", () => {
  it("renders LANShield heading and displays live health status", async () => {
    // Stub the API module so the component test verifies UI rendering cleanly
    vi.spyOn(healthApi, "fetchHealthStatus").mockResolvedValue({
      status: "ok",
      service: "LANShield",
      environment: "development",
      database: "connected",
      pihole_integration: "prepared_not_enabled",
      timestamp: "2026-11-27T16:00:00Z",
    });

    render(<App />);

    expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("OK")).toBeInTheDocument();
      expect(screen.getByText("connected")).toBeInTheDocument();
    });
  });
});
