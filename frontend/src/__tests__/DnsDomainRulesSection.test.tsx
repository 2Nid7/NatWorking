import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as dnsApi from "../api/dnsApi";
import { DnsDomainRulesSection } from "../components/DnsDomainRulesSection";
import type { DomainRule } from "../types/dns";

function makeRule(overrides: Partial<DomainRule> = {}): DomainRule {
  return {
    domain: "ads.example.com",
    rule_type: "deny",
    kind: "exact",
    comment: "Ad tracker",
    enabled: true,
    ...overrides,
  };
}

describe("DnsDomainRulesSection", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows initial loading state, lists blocklist rules, and avoids refetching cached tabs", async () => {
    let resolveBlock!: (value: { rules: DomainRule[] }) => void;
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockImplementationOnce(
        () =>
          new Promise<{ rules: DomainRule[] }>((resolve) => {
            resolveBlock = resolve;
          })
      )
      .mockResolvedValueOnce({
        rules: [
          makeRule({
            domain: "trusted.example.com",
            rule_type: "allow",
            comment: null,
            enabled: false,
          }),
        ],
      });

    render(<DnsDomainRulesSection />);

    expect(screen.getByText("Loading blocklist rules...")).toBeInTheDocument();

    resolveBlock({
      rules: [
        makeRule({
          domain: "ads.example.com",
          rule_type: "deny",
          comment: "Known tracker",
          enabled: true,
        }),
      ],
    });

    await waitFor(() => {
      expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    });
    expect(screen.getByText("Known tracker")).toBeInTheDocument();
    expect(screen.getByText("Enabled")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).toHaveBeenCalledWith("block");

    // Switch to Allowlist tab -> fetches "allow" once
    fireEvent.click(screen.getByRole("tab", { name: "Allowlist" }));
    await waitFor(() => {
      expect(screen.getByText("trusted.example.com")).toBeInTheDocument();
    });
    expect(screen.getByText("Disabled")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy).toHaveBeenNthCalledWith(2, "allow");

    // Switch back to Blocklist and back to Allowlist -> uses cached tab state without extra calls
    fireEvent.click(screen.getByRole("tab", { name: "Blocklist" }));
    expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Allowlist" }));
    expect(screen.getByText("trusted.example.com")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("renders empty states for both tabs", async () => {
    vi.spyOn(dnsApi, "fetchDomainRules").mockResolvedValue({ rules: [] });

    render(<DnsDomainRulesSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No exact domains in the blocklist yet.")
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: "Allowlist" }));

    await waitFor(() => {
      expect(
        screen.getByText("No exact domains in the allowlist yet.")
      ).toBeInTheDocument();
    });
  });

  it("adds domains with and without comment, validates blank input, and prevents duplicate submits", async () => {
    let resolveAdd!: (value: DomainRule) => void;
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValueOnce({ rules: [] })
      .mockResolvedValueOnce({
        rules: [
          makeRule({
            domain: "ads.example.com",
            comment: "Analytics block",
          }),
        ],
      })
      .mockResolvedValueOnce({
        rules: [
          makeRule({ domain: "cdn.allowed.test", rule_type: "allow", comment: null }),
        ],
      })
      .mockResolvedValueOnce({
        rules: [
          makeRule({ domain: "cdn.allowed.test", rule_type: "allow", comment: null }),
        ],
      });

    const addSpy = vi
      .spyOn(dnsApi, "addDomainRule")
      .mockImplementationOnce(
        () =>
          new Promise<DomainRule>((resolve) => {
            resolveAdd = resolve;
          })
      )
      .mockResolvedValueOnce(
        makeRule({
          domain: "cdn.allowed.test",
          rule_type: "allow",
          comment: null,
        })
      );

    render(<DnsDomainRulesSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No exact domains in the blocklist yet.")
      ).toBeInTheDocument();
    });

    // Blank submission shows client-side validation error without hitting API
    fireEvent.click(screen.getByRole("button", { name: "Add to Blocklist" }));
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Please enter a domain name to add."
    );
    expect(addSpy).not.toHaveBeenCalled();

    // Valid submission with comment + duplicate click/submit guard while pending
    fireEvent.change(screen.getByLabelText("Domain"), {
      target: { value: " ads.example.com " },
    });
    fireEvent.change(screen.getByLabelText("Comment (optional)"), {
      target: { value: " Analytics block " },
    });

    const form = screen
      .getByRole("button", { name: "Add to Blocklist" })
      .closest("form") as HTMLFormElement;
    fireEvent.submit(form);
    fireEvent.submit(form);

    expect(screen.getByRole("button", { name: "Adding..." })).toBeDisabled();
    expect(addSpy).toHaveBeenCalledTimes(1);
    expect(addSpy).toHaveBeenCalledWith("block", {
      domain: "ads.example.com",
      comment: "Analytics block",
    });

    resolveAdd(
      makeRule({ domain: "ads.example.com", comment: "Analytics block" })
    );

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added "ads.example.com" to the blocklist.'
      );
      expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    });
    expect(screen.getByLabelText("Domain")).toHaveValue("");
    expect(screen.getByLabelText("Comment (optional)")).toHaveValue("");

    // Switch to Allowlist tab and add a domain without a comment
    fireEvent.click(screen.getByRole("tab", { name: "Allowlist" }));
    await waitFor(() => {
      expect(screen.getByText("cdn.allowed.test")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Domain"), {
      target: { value: "cdn.allowed.test" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add to Allowlist" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added "cdn.allowed.test" to the allowlist.'
      );
    });
    expect(addSpy).toHaveBeenNthCalledWith(2, "allow", {
      domain: "cdn.allowed.test",
      comment: undefined,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it("requires confirmation before deleting a domain and supports cancellation", async () => {
    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValueOnce({
        rules: [makeRule({ domain: "ads.example.com" })],
      })
      .mockResolvedValueOnce({ rules: [] });
    const removeSpy = vi
      .spyOn(dnsApi, "removeDomainRule")
      .mockResolvedValue(undefined);

    render(<DnsDomainRulesSection />);

    await waitFor(() => {
      expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    });

    // Click Delete -> prompts confirmation; Cancel dismisses without API call
    fireEvent.click(screen.getByRole("button", { name: "Delete ads.example.com" }));
    expect(screen.getByText("Delete?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Delete?")).not.toBeInTheDocument();
    expect(removeSpy).not.toHaveBeenCalled();

    // Click Delete again -> Confirm deletes rule and refreshes active tab
    fireEvent.click(screen.getByRole("button", { name: "Delete ads.example.com" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Confirm delete ads.example.com" })
    );

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Removed "ads.example.com" from the blocklist.'
      );
      expect(
        screen.getByText("No exact domains in the blocklist yet.")
      ).toBeInTheDocument();
    });

    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(removeSpy).toHaveBeenCalledWith("block", "ads.example.com");
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("handles list, add, delete, and failed-refresh errors without erasing loaded rules", async () => {
    const existingRow = makeRule({
      domain: "existing.example.com",
      comment: "Keep me on error",
    });

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockRejectedValueOnce(new ApiError(503, "Pi-hole offline"))
      .mockResolvedValueOnce({ rules: [existingRow] })
      .mockRejectedValueOnce(new ApiError(503, "Refresh timed out"));

    vi.spyOn(dnsApi, "addDomainRule").mockRejectedValueOnce(
      new ApiError(422, "Invalid domain name format.")
    );
    vi.spyOn(dnsApi, "removeDomainRule").mockRejectedValueOnce(
      new ApiError(404, "Blocked domain rule 'existing.example.com' not found.")
    );

    render(<DnsDomainRulesSection />);

    // Initial list failure
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Blocklist error: Pi-hole offline"
      );
    });

    // Retry via Refresh -> loads existing rule
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(screen.getByText("existing.example.com")).toBeInTheDocument();
    });

    // Failed add keeps existing rules visible and displays backend error
    fireEvent.change(screen.getByLabelText("Domain"), {
      target: { value: "bad_domain" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add to Blocklist" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Invalid domain name format."
      );
    });
    expect(screen.getByText("existing.example.com")).toBeInTheDocument();

    // Failed delete keeps existing rules visible and displays backend error
    const tableRow = screen.getByText("existing.example.com").closest("tr") as HTMLElement;
    fireEvent.click(
      within(tableRow).getByRole("button", { name: "Delete existing.example.com" })
    );
    fireEvent.click(
      within(tableRow).getByRole("button", {
        name: "Confirm delete existing.example.com",
      })
    );
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Blocked domain rule 'existing.example.com' not found."
      );
    });
    expect(screen.getByText("existing.example.com")).toBeInTheDocument();

    // Failed refresh keeps previously loaded rules visible
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Blocklist error: Refresh timed out"
      );
    });
    expect(screen.getByText("existing.example.com")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("toggles rule enabled state, guards duplicate update clicks, and refreshes active tab", async () => {
    let resolveToggle!: (value: DomainRule) => void;
    const initialRule = makeRule({
      domain: "ads.example.com",
      comment: "Keep comment",
      enabled: true,
    });
    const disabledRule = makeRule({
      domain: "ads.example.com",
      comment: "Keep comment",
      enabled: false,
    });
    const reEnabledRule = makeRule({
      domain: "ads.example.com",
      comment: "Keep comment",
      enabled: true,
    });

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValueOnce({ rules: [initialRule] })
      .mockResolvedValueOnce({ rules: [disabledRule] })
      .mockResolvedValueOnce({ rules: [reEnabledRule] });

    const updateSpy = vi
      .spyOn(dnsApi, "updateDomainRule")
      .mockImplementationOnce(
        () =>
          new Promise<DomainRule>((resolve) => {
            resolveToggle = resolve;
          })
      )
      .mockResolvedValueOnce(reEnabledRule);

    render(<DnsDomainRulesSection />);

    await waitFor(() => {
      expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    });

    const disableBtn = screen.getByRole("button", {
      name: "Disable ads.example.com",
    });
    fireEvent.click(disableBtn);
    // Row button shows Updating... and is disabled while request is in flight
    expect(disableBtn).toBeDisabled();
    expect(disableBtn).toHaveTextContent("Updating...");
    fireEvent.click(disableBtn);
    expect(updateSpy).toHaveBeenCalledTimes(1);
    expect(updateSpy).toHaveBeenCalledWith("block", "ads.example.com", {
      enabled: false,
    });

    resolveToggle(disabledRule);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Disabled "ads.example.com".'
      );
      expect(screen.getByText("Disabled")).toBeInTheDocument();
    });

    // Now re-enable the disabled rule
    fireEvent.click(
      screen.getByRole("button", { name: "Enable ads.example.com" })
    );
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Enabled "ads.example.com".'
      );
      expect(screen.getByText("Enabled")).toBeInTheDocument();
    });
    expect(updateSpy).toHaveBeenNthCalledWith(2, "block", "ads.example.com", {
      enabled: true,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("edits, cancels, saves comments with duplicate-submit guard, and preserves rules on failed update", async () => {
    let resolveCommentSave!: (value: DomainRule) => void;
    const originalRule = makeRule({
      domain: "ads.example.com",
      comment: "Old note",
      enabled: true,
    });
    const updatedRule = makeRule({
      domain: "ads.example.com",
      comment: "Updated note",
      enabled: true,
    });

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchDomainRules")
      .mockResolvedValueOnce({ rules: [originalRule] })
      .mockResolvedValueOnce({ rules: [updatedRule] });

    const updateSpy = vi
      .spyOn(dnsApi, "updateDomainRule")
      .mockImplementationOnce(
        () =>
          new Promise<DomainRule>((resolve) => {
            resolveCommentSave = resolve;
          })
      )
      .mockRejectedValueOnce(new ApiError(503, "Pi-hole unavailable"));

    render(<DnsDomainRulesSection />);

    await waitFor(() => {
      expect(screen.getByText("Old note")).toBeInTheDocument();
    });

    // Enter edit mode and cancel -> no API call
    fireEvent.click(screen.getByRole("button", { name: "Edit ads.example.com" }));
    const editInput = screen.getByLabelText("Edit comment for ads.example.com");
    fireEvent.change(editInput, { target: { value: "Temporary text" } });
    fireEvent.click(
      screen.getByRole("button", { name: "Cancel edit for ads.example.com" })
    );
    expect(
      screen.queryByLabelText("Edit comment for ads.example.com")
    ).not.toBeInTheDocument();
    expect(screen.getByText("Old note")).toBeInTheDocument();
    expect(updateSpy).not.toHaveBeenCalled();

    // Enter edit mode, modify comment, and submit twice -> only 1 PATCH sent
    fireEvent.click(screen.getByRole("button", { name: "Edit ads.example.com" }));
    const input = screen.getByLabelText("Edit comment for ads.example.com");
    fireEvent.change(input, { target: { value: "Updated note" } });
    const editForm = input.closest("form") as HTMLFormElement;
    fireEvent.submit(editForm);
    fireEvent.submit(editForm);

    const saveBtn = screen.getByRole("button", {
      name: "Save comment for ads.example.com",
    });
    expect(saveBtn).toBeDisabled();
    expect(saveBtn).toHaveTextContent("Saving...");
    expect(updateSpy).toHaveBeenCalledTimes(1);
    expect(updateSpy).toHaveBeenCalledWith("block", "ads.example.com", {
      comment: "Updated note",
    });

    resolveCommentSave(updatedRule);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Updated comment for "ads.example.com".'
      );
      expect(screen.getByText("Updated note")).toBeInTheDocument();
    });

    // Failed update keeps displayed rules intact and shows error
    fireEvent.click(
      screen.getByRole("button", { name: "Disable ads.example.com" })
    );
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Pi-hole unavailable");
    });
    expect(screen.getByText("ads.example.com")).toBeInTheDocument();
    expect(screen.getByText("Updated note")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });
});
