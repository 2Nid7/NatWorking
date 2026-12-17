import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { changePassword } from "../api/authApi";
import * as authApi from "../api/authApi";
import { getAccessToken, setAccessToken } from "../api/client";
import * as dnsApi from "../api/dnsApi";
import * as healthApi from "../api/healthApi";
import { ChangePasswordForm } from "../components/ChangePasswordForm";

function stubDashboardApis() {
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

function mockAuthenticatedRefresh(token = "active-jwt-token") {
  return vi.spyOn(authApi, "refreshSession").mockResolvedValueOnce({
    access_token: token,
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

function fillPasswordFields(currentPw: string, newPw: string, confirmPw: string) {
  fireEvent.change(screen.getByLabelText("Current Password"), {
    target: { value: currentPw },
  });
  fireEvent.change(screen.getByLabelText("New Password"), {
    target: { value: newPw },
  });
  fireEvent.change(screen.getByLabelText("Confirm New Password"), {
    target: { value: confirmPw },
  });
}

describe("authApi.changePassword and Account / Change Password UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setAccessToken(null);
    window.history.pushState({}, "", "/");
  });

  afterEach(() => {
    setAccessToken(null);
  });

  it("sends PUT /api/v1/auth/password with JSON payload via apiRequest", async () => {
    setAccessToken("active-jwt");
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ message: "Password updated successfully." }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    const res = await changePassword({
      current_password: "OldPassword!1",
      new_password: "NewPassword!2",
    });

    expect(res).toEqual({ message: "Password updated successfully." });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/auth/password");
    expect(init.method).toBe("PUT");
    expect((init.headers as Record<string, string>).Authorization).toBe(
      "Bearer active-jwt"
    );
    expect(JSON.parse(init.body as string)).toEqual({
      current_password: "OldPassword!1",
      new_password: "NewPassword!2",
    });
  });

  it("validates mismatch, short, whitespace-only, insufficient non-whitespace, and identical passwords without calling API", async () => {
    const changeSpy = vi.spyOn(authApi, "changePassword");
    render(
      <MemoryRouter>
        <ChangePasswordForm />
      </MemoryRouter>
    );

    const invalidCases: Array<[string, string, string, RegExp]> = [
      ["CurrentPass!1", "NewStrong!1", "Different!2", /do not match/i],
      ["CurrentPass!1", "short1", "short1", /at least 8 non-whitespace/i],
      ["CurrentPass!1", "        ", "        ", /blank or whitespace-only/i],
      ["CurrentPass!1", "   ab12   ", "   ab12   ", /at least 8 non-whitespace/i],
      ["CurrentPass!1", "CurrentPass!1", "CurrentPass!1", /must be different/i],
    ];

    for (const [cur, next, conf, expectedMsg] of invalidCases) {
      fillPasswordFields(cur, next, conf);
      fireEvent.click(screen.getByRole("button", { name: "Update Password" }));
      expect(screen.getByRole("alert")).toHaveTextContent(expectedMsg);
    }

    expect(changeSpy).not.toHaveBeenCalled();
  });

  it("displays success feedback, clears password inputs, and prevents duplicate submissions", async () => {
    let resolveChange!: (value: { message: string }) => void;
    const changeSpy = vi.spyOn(authApi, "changePassword").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveChange = resolve;
        })
    );

    render(
      <MemoryRouter>
        <ChangePasswordForm />
      </MemoryRouter>
    );

    fillPasswordFields("OldPass!123", "  NewPass!456  ", "  NewPass!456  ");

    const submitBtn = screen.getByRole("button", { name: "Update Password" });
    fireEvent.click(submitBtn);
    await waitFor(() => expect(resolveChange).toBeDefined());

    const busyBtn = screen.getByRole("button", { name: "Updating Password..." });
    expect(busyBtn).toBeDisabled();
    fireEvent.submit(busyBtn.closest("form")!);
    expect(changeSpy).toHaveBeenCalledTimes(1);
    expect(changeSpy).toHaveBeenCalledWith({
      current_password: "OldPass!123",
      new_password: "  NewPass!456  ",
    });

    resolveChange({ message: "Password updated successfully." });

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        "Password updated successfully."
      );
    });

    expect(
      (screen.getByLabelText("Current Password") as HTMLInputElement).value
    ).toBe("");
    expect(
      (screen.getByLabelText("New Password") as HTMLInputElement).value
    ).toBe("");
    expect(
      (screen.getByLabelText("Confirm New Password") as HTMLInputElement).value
    ).toBe("");
  });

  it("redirects unauthenticated visitors on /account to /login", async () => {
    vi.spyOn(authApi, "refreshSession").mockRejectedValueOnce(new Error("No cookie"));
    window.history.pushState({}, "", "/account");

    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Sign in to LANShield" })
      ).toBeInTheDocument();
    });
  });

  it("navigates from dashboard to /account and back, keeps user signed in on 400 and success", async () => {
    mockAuthenticatedRefresh("initial-jwt");
    stubDashboardApis();

    const changeSpy = vi
      .spyOn(authApi, "changePassword")
      .mockRejectedValueOnce(new Error("Current password is incorrect."))
      .mockResolvedValueOnce({ message: "Password updated successfully." });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole("link", { name: "Account" })
    );

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Account Settings" })
      ).toBeInTheDocument();
    });

    // Wrong current password shows error without logging out
    fillPasswordFields("WrongPass!1", "NewStrongPass!2", "NewStrongPass!2");
    fireEvent.click(screen.getByRole("button", { name: "Update Password" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Current password is incorrect."
      );
    });
    expect(getAccessToken()).toBe("initial-jwt");
    expect(
      screen.getByRole("heading", { name: "Account Settings" })
    ).toBeInTheDocument();

    // Correct current password succeeds and keeps session authenticated
    fillPasswordFields("OldStrongPass!1", "NewStrongPass!2", "NewStrongPass!2");
    fireEvent.click(screen.getByRole("button", { name: "Update Password" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        "Password updated successfully."
      );
    });
    expect(changeSpy).toHaveBeenCalledTimes(2);
    expect(getAccessToken()).toBe("initial-jwt");

    // Navigate back to Dashboard via AppShell primary navigation
    fireEvent.click(screen.getByRole("link", { name: "Dashboard" }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "LANShield" })).toBeInTheDocument();
    });
  });

  it("transparently refreshes an expired access token during password change and retries once", async () => {
    mockAuthenticatedRefresh("expired-jwt");
    window.history.pushState({}, "", "/account");

    const fetchMock = vi
      .fn()
      // 1. Initial PUT /api/v1/auth/password -> 401
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Invalid or expired access token." }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      // 2. Shared single-flight POST /api/v1/auth/refresh -> 200
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "refreshed-jwt" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      // 3. Replayed PUT /api/v1/auth/password -> 200
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ message: "Password updated successfully." }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Account Settings" })
      ).toBeInTheDocument();
    });

    fillPasswordFields("OldStrongPass!1", "NewStrongPass!2", "NewStrongPass!2");
    fireEvent.click(screen.getByRole("button", { name: "Update Password" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        "Password updated successfully."
      );
    });

    expect(getAccessToken()).toBe("refreshed-jwt");
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(
      (fetchMock.mock.calls[2][1].headers as Record<string, string>).Authorization
    ).toBe("Bearer refreshed-jwt");
  });

  it("redirects to /login when refresh fails during password change", async () => {
    mockAuthenticatedRefresh("expired-jwt");
    window.history.pushState({}, "", "/account");

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Refresh session expired." }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Account Settings" })
      ).toBeInTheDocument();
    });

    fillPasswordFields("OldStrongPass!1", "NewStrongPass!2", "NewStrongPass!2");
    fireEvent.click(screen.getByRole("button", { name: "Update Password" }));

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Sign in to LANShield" })
      ).toBeInTheDocument();
    });
    expect(getAccessToken()).toBeNull();
  });
});
