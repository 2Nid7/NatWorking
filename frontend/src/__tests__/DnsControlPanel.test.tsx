import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DnsControlPanel } from "../components/DnsControlPanel";
import type { DNSStatusResponse } from "../types/dns";

function makeStatus(
  overrides: Partial<DNSStatusResponse> = {}
): DNSStatusResponse {
  return {
    enabled: true,
    status: "enabled",
    timer_seconds: null,
    total_queries: 100,
    blocked_queries: 25,
    percent_blocked: 25.0,
    domains_being_blocked: 81677,
    active_clients: 4,
    ...overrides,
  };
}

describe("DnsControlPanel", () => {
  it("supports timed pause durations of 300, 900, and 3600 seconds", () => {
    const onToggle = vi.fn();
    render(
      <DnsControlPanel
        dnsStatus={makeStatus()}
        busy={false}
        actionMessage={null}
        error={null}
        onToggle={onToggle}
        onRefreshGravity={vi.fn()}
      />
    );

    const select = screen.getByLabelText("Pause duration") as HTMLSelectElement;
    expect(
      Array.from(select.options).map((option) => option.value)
    ).toEqual(["300", "900", "3600"]);

    // Default 5 min (300s)
    fireEvent.click(screen.getByRole("button", { name: "Pause 5 Min" }));
    expect(onToggle).toHaveBeenNthCalledWith(1, false, 300);

    // 15 minutes (900s)
    fireEvent.change(select, { target: { value: "900" } });
    fireEvent.click(screen.getByRole("button", { name: "Pause 15 Min" }));
    expect(onToggle).toHaveBeenNthCalledWith(2, false, 900);

    // 1 hour (3600s)
    fireEvent.change(select, { target: { value: "3600" } });
    fireEvent.click(screen.getByRole("button", { name: "Pause 1 Hour" }));
    expect(onToggle).toHaveBeenNthCalledWith(3, false, 3600);
  });

  it("requires confirmation before disabling filtering indefinitely and handles cancel/confirm", () => {
    const onToggle = vi.fn();
    const { rerender } = render(
      <DnsControlPanel
        dnsStatus={makeStatus({ enabled: true })}
        busy={false}
        actionMessage={null}
        error={null}
        onToggle={onToggle}
        onRefreshGravity={vi.fn()}
      />
    );

    // Clicking Disable Filtering does not call onToggle immediately
    fireEvent.click(screen.getByRole("button", { name: "Disable Filtering" }));
    expect(onToggle).not.toHaveBeenCalled();
    expect(
      screen.getByText(
        /Disable DNS filtering indefinitely\? Network-wide ad and tracker blocking will remain disabled until you manually enable it again\./i
      )
    ).toBeInTheDocument();

    // Cancel closes confirmation without calling onToggle
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.queryByRole("region", { name: "Confirm indefinite disable" })
    ).not.toBeInTheDocument();
    expect(onToggle).not.toHaveBeenCalled();

    // Confirm calls indefinite disable onToggle(false)
    fireEvent.click(screen.getByRole("button", { name: "Disable Filtering" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Disable" }));
    expect(onToggle).toHaveBeenCalledTimes(1);
    expect(onToggle).toHaveBeenCalledWith(false);

    // Once status transitions to disabled, confirmation closes and Enable Filtering renders
    rerender(
      <DnsControlPanel
        dnsStatus={makeStatus({ enabled: false, status: "disabled", timer_seconds: null })}
        busy={false}
        actionMessage="DNS filtering disabled."
        error={null}
        onToggle={onToggle}
        onRefreshGravity={vi.fn()}
      />
    );
    expect(
      screen.queryByRole("region", { name: "Confirm indefinite disable" })
    ).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("DNS filtering disabled.");

    fireEvent.click(screen.getByRole("button", { name: "Enable Filtering" }));
    expect(onToggle).toHaveBeenNthCalledWith(2, true);
  });

  it("prevents duplicate requests when busy and renders error feedback", () => {
    const onToggle = vi.fn();
    const onRefreshGravity = vi.fn();
    render(
      <DnsControlPanel
        dnsStatus={makeStatus({ enabled: true })}
        busy={true}
        actionMessage={null}
        error="Pi-hole DNS engine API is currently unreachable."
        onToggle={onToggle}
        onRefreshGravity={onRefreshGravity}
      />
    );

    expect(screen.getByRole("alert")).toHaveTextContent(
      "DNS service error: Pi-hole DNS engine API is currently unreachable."
    );

    const pauseBtn = screen.getByRole("button", { name: "Pause 5 Min" });
    const disableBtn = screen.getByRole("button", { name: "Disable Filtering" });
    const gravityBtn = screen.getByRole("button", { name: "Working..." });
    const select = screen.getByLabelText("Pause duration");

    expect(pauseBtn).toBeDisabled();
    expect(disableBtn).toBeDisabled();
    expect(gravityBtn).toBeDisabled();
    expect(select).toBeDisabled();

    fireEvent.click(pauseBtn);
    fireEvent.click(disableBtn);
    fireEvent.click(gravityBtn);
    expect(onToggle).not.toHaveBeenCalled();
    expect(onRefreshGravity).not.toHaveBeenCalled();
  });

  it("renders loading state, switches to unavailable state on error, and recovers after refresh", () => {
    const onToggle = vi.fn();
    const onRefreshGravity = vi.fn();

    const { rerender } = render(
      <DnsControlPanel
        dnsStatus={null}
        loading={true}
        busy={false}
        actionMessage={null}
        error={null}
        onToggle={onToggle}
        onRefreshGravity={onRefreshGravity}
      />
    );

    expect(screen.getByText("Loading live Pi-hole metrics...")).toBeInTheDocument();
    expect(
      screen.queryByText(/Live Pi-hole status is currently unavailable/i)
    ).not.toBeInTheDocument();

    // Failed initial load finishes with loading=false and error set
    rerender(
      <DnsControlPanel
        dnsStatus={null}
        loading={false}
        busy={false}
        actionMessage={null}
        error="Pi-hole offline"
        onToggle={onToggle}
        onRefreshGravity={onRefreshGravity}
      />
    );

    expect(screen.getByRole("alert")).toHaveTextContent(
      "DNS service error: Pi-hole offline"
    );
    expect(
      screen.getByText(
        "Live Pi-hole status is currently unavailable. Use Refresh to retry."
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Loading live Pi-hole metrics...")
    ).not.toBeInTheDocument();

    // Recovery after successful connectivity refresh
    rerender(
      <DnsControlPanel
        dnsStatus={makeStatus({ enabled: true, domains_being_blocked: 90000 })}
        loading={false}
        busy={false}
        actionMessage={null}
        error={null}
        onToggle={onToggle}
        onRefreshGravity={onRefreshGravity}
      />
    );

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(
      screen.queryByText(/Live Pi-hole status is currently unavailable/i)
    ).not.toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("90,000")).toBeInTheDocument();
  });
});
