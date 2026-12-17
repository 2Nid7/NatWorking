import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as dnsApi from "../api/dnsApi";
import {
  DnsFilterListsSection,
  MAX_FILTER_LIST_URL_LENGTH,
  isValidSubscriptionUrl,
} from "../components/DnsFilterListsSection";
import type { FilterList } from "../types/dns";

function makeFilterList(overrides: Partial<FilterList> = {}): FilterList {
  return {
    id: 1,
    address: "https://example.org/hosts.txt",
    type: "block",
    comment: "Default blocklist",
    groups: [0],
    enabled: true,
    ...overrides,
  };
}

describe("DnsFilterListsSection", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows initial loading state and renders filter list subscriptions", async () => {
    let resolveFetch!: (value: { lists: FilterList[] }) => void;
    const fetchSpy = vi.spyOn(dnsApi, "fetchFilterLists").mockReturnValue(
      new Promise<{ lists: FilterList[] }>((resolve) => {
        resolveFetch = resolve;
      })
    );

    render(<DnsFilterListsSection />);

    expect(
      screen.getByText("Loading filter list subscriptions...")
    ).toBeInTheDocument();

    resolveFetch({
      lists: [
        makeFilterList({
          id: 1,
          address: "https://block.example.org/ads.txt",
          type: "block",
          comment: "Primary adlist",
          groups: [0, 2],
          enabled: true,
        }),
        makeFilterList({
          id: 2,
          address: "https://allow.example.org/safe.txt",
          type: "allow",
          comment: null,
          groups: [],
          enabled: false,
        }),
      ],
    });

    await waitFor(() => {
      expect(
        screen.getByText("https://block.example.org/ads.txt")
      ).toBeInTheDocument();
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const blockRow = screen
      .getByText("https://block.example.org/ads.txt")
      .closest("tr") as HTMLElement;
    expect(within(blockRow).getByText("Primary adlist")).toBeInTheDocument();
    expect(within(blockRow).getByText("0, 2")).toBeInTheDocument();
    expect(within(blockRow).getByText("Enabled")).toBeInTheDocument();

    const allowRow = screen
      .getByText("https://allow.example.org/safe.txt")
      .closest("tr") as HTMLElement;
    expect(within(allowRow).getByText("Allow")).toBeInTheDocument();
    expect(within(allowRow).getByText("None")).toBeInTheDocument();
    expect(within(allowRow).getByText("Disabled")).toBeInTheDocument();
  });

  it("renders empty state when no subscriptions exist", async () => {
    vi.spyOn(dnsApi, "fetchFilterLists").mockResolvedValue({ lists: [] });

    render(<DnsFilterListsSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No filter list subscriptions configured yet.")
      ).toBeInTheDocument();
    });
  });

  it("validates URL input, adds block and allow subscriptions, and prevents duplicate submits", async () => {
    let resolveAdd!: (value: FilterList) => void;
    const blockEntry = makeFilterList({
      id: 10,
      address: "https://lists.example.net/block.txt",
      type: "block",
      comment: "Strict ads",
      enabled: true,
    });
    const allowEntry = makeFilterList({
      id: 11,
      address: "https://lists.example.net/allow.txt",
      type: "allow",
      comment: null,
      enabled: false,
    });

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchFilterLists")
      .mockResolvedValueOnce({ lists: [] })
      .mockResolvedValueOnce({ lists: [blockEntry] })
      .mockResolvedValueOnce({ lists: [blockEntry, allowEntry] });

    const addSpy = vi
      .spyOn(dnsApi, "addFilterList")
      .mockImplementationOnce(
        () =>
          new Promise<FilterList>((resolve) => {
            resolveAdd = resolve;
          })
      )
      .mockResolvedValueOnce(allowEntry);

    render(<DnsFilterListsSection />);

    await waitFor(() => {
      expect(
        screen.getByText("No filter list subscriptions configured yet.")
      ).toBeInTheDocument();
    });

    // Invalid URL rejected client-side without calling API
    fireEvent.change(screen.getByLabelText("Subscription URL"), {
      target: { value: "not-a-valid-url" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Subscription" }));
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Please enter a valid public https:// filter list URL."
    );
    expect(addSpy).not.toHaveBeenCalled();

    // Submit valid block subscription twice -> duplicate submit blocked
    fireEvent.change(screen.getByLabelText("Subscription URL"), {
      target: { value: " https://lists.example.net/block.txt " },
    });
    fireEvent.change(screen.getByLabelText("Comment (optional)"), {
      target: { value: " Strict ads " },
    });

    const form = screen
      .getByRole("button", { name: "Add Subscription" })
      .closest("form") as HTMLFormElement;
    fireEvent.submit(form);
    fireEvent.submit(form);

    expect(screen.getByRole("button", { name: "Adding..." })).toBeDisabled();
    expect(addSpy).toHaveBeenCalledTimes(1);
    expect(addSpy).toHaveBeenCalledWith({
      address: "https://lists.example.net/block.txt",
      type: "block",
      comment: "Strict ads",
      enabled: true,
    });

    resolveAdd(blockEntry);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added block list "https://lists.example.net/block.txt".'
      );
      expect(
        screen.getByText("https://lists.example.net/block.txt")
      ).toBeInTheDocument();
    });

    // Add disabled allow subscription
    fireEvent.change(screen.getByLabelText("Subscription URL"), {
      target: { value: "https://lists.example.net/allow.txt" },
    });
    fireEvent.change(screen.getByLabelText("List Type"), {
      target: { value: "allow" },
    });
    fireEvent.click(screen.getByLabelText("Enabled"));
    fireEvent.click(screen.getByRole("button", { name: "Add Subscription" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        'Added allow list "https://lists.example.net/allow.txt".'
      );
    });
    expect(addSpy).toHaveBeenNthCalledWith(2, {
      address: "https://lists.example.net/allow.txt",
      type: "allow",
      comment: undefined,
      enabled: false,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("edits comments, cancels edits, toggles enabled state, and confirms/cancels deletion", async () => {
    const initial = makeFilterList({
      id: 1,
      address: "https://example.org/hosts.txt",
      type: "block",
      comment: "Old note",
      enabled: true,
    });
    const commentUpdated = makeFilterList({
      ...initial,
      comment: "New note",
    });
    const disabledItem = makeFilterList({
      ...commentUpdated,
      enabled: false,
    });

    const fetchSpy = vi
      .spyOn(dnsApi, "fetchFilterLists")
      .mockResolvedValueOnce({ lists: [initial] })
      .mockResolvedValueOnce({ lists: [commentUpdated] })
      .mockResolvedValueOnce({ lists: [disabledItem] })
      .mockResolvedValueOnce({ lists: [] });

    const updateSpy = vi
      .spyOn(dnsApi, "updateFilterList")
      .mockResolvedValueOnce(commentUpdated)
      .mockResolvedValueOnce(disabledItem);

    const removeSpy = vi
      .spyOn(dnsApi, "removeFilterList")
      .mockResolvedValueOnce(undefined);

    render(<DnsFilterListsSection />);

    await waitFor(() => {
      expect(screen.getByText("Old note")).toBeInTheDocument();
    });

    // Edit and cancel -> no PATCH request
    fireEvent.click(
      screen.getByRole("button", { name: "Edit https://example.org/hosts.txt" })
    );
    const editInput = screen.getByLabelText(
      "Edit comment for https://example.org/hosts.txt"
    );
    fireEvent.change(editInput, { target: { value: "Discarded text" } });
    fireEvent.click(
      screen.getByRole("button", {
        name: "Cancel edit for https://example.org/hosts.txt",
      })
    );
    expect(screen.getByText("Old note")).toBeInTheDocument();
    expect(updateSpy).not.toHaveBeenCalled();

    // Edit and save comment -> omits enabled/groups
    fireEvent.click(
      screen.getByRole("button", { name: "Edit https://example.org/hosts.txt" })
    );
    fireEvent.change(
      screen.getByLabelText("Edit comment for https://example.org/hosts.txt"),
      { target: { value: "New note" } }
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Save comment for https://example.org/hosts.txt",
      })
    );

    await waitFor(() => {
      expect(screen.getByText("New note")).toBeInTheDocument();
    });
    expect(updateSpy).toHaveBeenNthCalledWith(1, {
      address: "https://example.org/hosts.txt",
      type: "block",
      comment: "New note",
    });

    // Toggle enabled -> omits comment/groups
    fireEvent.click(
      screen.getByRole("button", {
        name: "Disable https://example.org/hosts.txt",
      })
    );
    await waitFor(() => {
      expect(screen.getByText("Disabled")).toBeInTheDocument();
    });
    expect(updateSpy).toHaveBeenNthCalledWith(2, {
      address: "https://example.org/hosts.txt",
      type: "block",
      enabled: false,
    });

    // Delete cancel -> no DELETE request
    const row = screen
      .getByText("https://example.org/hosts.txt")
      .closest("tr") as HTMLElement;
    fireEvent.click(
      within(row).getByRole("button", {
        name: "Delete https://example.org/hosts.txt",
      })
    );
    fireEvent.click(within(row).getByRole("button", { name: "Cancel" }));
    expect(removeSpy).not.toHaveBeenCalled();

    // Delete confirm -> removes and refreshes
    fireEvent.click(
      within(row).getByRole("button", {
        name: "Delete https://example.org/hosts.txt",
      })
    );
    fireEvent.click(
      within(row).getByRole("button", {
        name: "Confirm delete https://example.org/hosts.txt",
      })
    );

    await waitFor(() => {
      expect(
        screen.getByText("No filter list subscriptions configured yet.")
      ).toBeInTheDocument();
    });
    expect(removeSpy).toHaveBeenCalledWith({
      address: "https://example.org/hosts.txt",
      type: "block",
    });
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it("displays API errors and preserves previously loaded subscriptions on failed refresh or mutation", async () => {
    const existing = makeFilterList({
      id: 9,
      address: "https://keep.example.org/list.txt",
      comment: "Keep visible",
    });

    vi.spyOn(dnsApi, "fetchFilterLists")
      .mockRejectedValueOnce(new ApiError(503, "Pi-hole unreachable"))
      .mockResolvedValueOnce({ lists: [existing] })
      .mockRejectedValueOnce(new ApiError(503, "Refresh failed"));

    vi.spyOn(dnsApi, "addFilterList").mockRejectedValueOnce(
      new ApiError(502, "Duplicate subscription")
    );
    vi.spyOn(dnsApi, "updateFilterList").mockRejectedValueOnce(
      new ApiError(404, "List not found")
    );
    vi.spyOn(dnsApi, "removeFilterList").mockRejectedValueOnce(
      new ApiError(503, "Pi-hole offline")
    );

    render(<DnsFilterListsSection />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Filter lists error: Pi-hole unreachable"
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(
        screen.getByText("https://keep.example.org/list.txt")
      ).toBeInTheDocument();
    });

    // Failed add preserves existing row
    fireEvent.change(screen.getByLabelText("Subscription URL"), {
      target: { value: "https://dup.example.org/list.txt" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Subscription" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Duplicate subscription"
      );
    });
    expect(
      screen.getByText("https://keep.example.org/list.txt")
    ).toBeInTheDocument();

    // Failed toggle preserves existing row
    fireEvent.click(
      screen.getByRole("button", {
        name: "Disable https://keep.example.org/list.txt",
      })
    );
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("List not found");
    });
    expect(
      screen.getByText("https://keep.example.org/list.txt")
    ).toBeInTheDocument();

    // Failed delete preserves existing row
    fireEvent.click(
      screen.getByRole("button", {
        name: "Delete https://keep.example.org/list.txt",
      })
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Confirm delete https://keep.example.org/list.txt",
      })
    );
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Pi-hole offline");
    });
    expect(
      screen.getByText("https://keep.example.org/list.txt")
    ).toBeInTheDocument();

    // Failed refresh preserves existing row
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Filter lists error: Refresh failed"
      );
    });
    expect(
      screen.getByText("https://keep.example.org/list.txt")
    ).toBeInTheDocument();
  });

  it("enforces consistent client-side HTTPS and SSRF safeguards for filter-list URLs", async () => {
    // Valid public HTTPS URLs pass
    expect(isValidSubscriptionUrl("https://example.org/StevenBlack/hosts")).toBe(
      true
    );
    expect(isValidSubscriptionUrl("https://1.1.1.1:8443/hosts.txt")).toBe(true);
    expect(
      isValidSubscriptionUrl("https://[2606:4700:4700::1111]/hosts.txt")
    ).toBe(true);

    // Unsafe URLs fail consistently with backend rules
    const tooLong = `https://example.org/${"a".repeat(MAX_FILTER_LIST_URL_LENGTH)}`;
    for (const badUrl of [
      "http://example.org/hosts.txt",
      "https://localhost/hosts.txt",
      "https://sub.localhost/hosts.txt",
      "https://pihole/hosts.txt",
      "https://router.local/hosts.txt",
      "https://internal.internal/hosts.txt",
      "https://127.0.0.1/hosts.txt",
      "https://10.0.0.1/hosts.txt",
      "https://172.16.0.1/hosts.txt",
      "https://192.168.1.1/hosts.txt",
      "https://169.254.169.254/latest/meta-data",
      "https://100.64.0.1/hosts.txt",
      "https://0.0.0.0/hosts.txt",
      "https://224.0.0.1/hosts.txt",
      "https://[::1]/hosts.txt",
      "https://[::]/hosts.txt",
      "https://[fe80::1]/hosts.txt",
      "https://[fc00::1]/hosts.txt",
      "https://[::ffff:127.0.0.1]/hosts.txt",
      "https://user:pass@example.org/hosts.txt",
      "https://@example.org/hosts.txt",
      "https://example.org:0/hosts.txt",
      "https://example.org:/hosts.txt",
      "https://example.org/my list.txt",
      tooLong,
    ]) {
      expect(isValidSubscriptionUrl(badUrl), `Expected false for ${badUrl}`).toBe(
        false
      );
    }

    vi.spyOn(dnsApi, "fetchFilterLists").mockResolvedValue({ lists: [] });
    const addSpy = vi.spyOn(dnsApi, "addFilterList");

    render(<DnsFilterListsSection />);
    await waitFor(() => {
      expect(
        screen.getByText("No filter list subscriptions configured yet.")
      ).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Subscription URL"), {
      target: { value: "http://example.org/hosts.txt" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Subscription" }));

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Please enter a valid public https:// filter list URL."
    );
    expect(addSpy).not.toHaveBeenCalled();
  });

  it("allows editing metadata and deleting an existing legacy HTTP subscription", async () => {
    const legacyList = makeFilterList({
      id: 42,
      address: "http://legacy.example.org/hosts.txt",
      type: "block",
      comment: "Legacy HTTP rule",
      enabled: true,
    });
    const updatedLegacy = makeFilterList({
      ...legacyList,
      comment: "Updated legacy comment",
    });

    vi.spyOn(dnsApi, "fetchFilterLists")
      .mockResolvedValueOnce({ lists: [legacyList] })
      .mockResolvedValueOnce({ lists: [updatedLegacy] })
      .mockResolvedValueOnce({ lists: [] });
    const updateSpy = vi
      .spyOn(dnsApi, "updateFilterList")
      .mockResolvedValueOnce(updatedLegacy);
    const removeSpy = vi
      .spyOn(dnsApi, "removeFilterList")
      .mockResolvedValueOnce(undefined);

    render(<DnsFilterListsSection />);

    await waitFor(() => {
      expect(
        screen.getByText("http://legacy.example.org/hosts.txt")
      ).toBeInTheDocument();
    });

    // Edit metadata on legacy HTTP list
    fireEvent.click(
      screen.getByRole("button", {
        name: "Edit http://legacy.example.org/hosts.txt",
      })
    );
    fireEvent.change(
      screen.getByLabelText("Edit comment for http://legacy.example.org/hosts.txt"),
      { target: { value: "Updated legacy comment" } }
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Save comment for http://legacy.example.org/hosts.txt",
      })
    );

    await waitFor(() => {
      expect(screen.getByText("Updated legacy comment")).toBeInTheDocument();
    });
    expect(updateSpy).toHaveBeenCalledWith({
      address: "http://legacy.example.org/hosts.txt",
      type: "block",
      comment: "Updated legacy comment",
    });

    // Delete legacy HTTP list after confirmation
    fireEvent.click(
      screen.getByRole("button", {
        name: "Delete http://legacy.example.org/hosts.txt",
      })
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Confirm delete http://legacy.example.org/hosts.txt",
      })
    );

    await waitFor(() => {
      expect(
        screen.getByText("No filter list subscriptions configured yet.")
      ).toBeInTheDocument();
    });
    expect(removeSpy).toHaveBeenCalledWith({
      address: "http://legacy.example.org/hosts.txt",
      type: "block",
    });
  });
});
