import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  addFilterList,
  fetchFilterLists,
  removeFilterList,
  updateFilterList,
} from "../api/dnsApi";
import type { FilterList, FilterListType } from "../types/dns";
import { extractErrorMessage } from "../utils/errors";

function makeListKey(listType: FilterListType, address: string): string {
  return `${listType}:${address}`;
}

export const MAX_FILTER_LIST_URL_LENGTH = 2048;

const LOCAL_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
]);

const LOCAL_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".lan",
  ".home",
  ".home.arpa",
  ".intranet",
  ".corp",
  ".arpa",
];

const HOST_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST_TLD_PATTERN = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function isUnsafeIpv4Bytes(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((n) => n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast (224-239) & reserved/broadcast (240-255)
  return false;
}

function expandIpv6ToHextets(host: string): number[] | null {
  let working = host;
  // Convert trailing embedded dotted IPv4 (e.g. ::ffff:127.0.0.1) to two hex groups.
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const ipv4Part = working.slice(lastColon + 1);
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ipv4Part)) {
      return null;
    }
    const octets = ipv4Part.split(".").map(Number);
    if (octets.some((n) => n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const right =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(":")
      : [];

  const totalExplicit = left.length + right.length;
  if (
    (doubleColonParts.length === 1 && totalExplicit !== 8) ||
    (doubleColonParts.length === 2 && totalExplicit >= 8)
  ) {
    return null;
  }

  const zeros = doubleColonParts.length === 2 ? new Array(8 - totalExplicit).fill("0") : [];
  const fullParts = [...left, ...zeros, ...right];
  if (fullParts.length !== 8) {
    return null;
  }

  const hextets: number[] = [];
  for (const part of fullParts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return null;
    }
    hextets.push(Number.parseInt(part, 16));
  }
  return hextets;
}

function isUnsafeIpv6(host: string): boolean {
  const hextets = expandIpv6ToHextets(host);
  if (hextets === null) {
    return true;
  }

  const isAllZeroPrefix = hextets.slice(0, 7).every((h) => h === 0);
  // Unspecified (::) and loopback (::1)
  if (isAllZeroPrefix && (hextets[7] === 0 || hextets[7] === 1)) {
    return true;
  }
  // ULA / unique local fc00::/7
  if ((hextets[0] & 0xfe00) === 0xfc00) {
    return true;
  }
  // Link-local fe80::/10 and deprecated site-local fec0::/10
  if ((hextets[0] & 0xffc0) === 0xfe80 || (hextets[0] & 0xffc0) === 0xfec0) {
    return true;
  }
  // Multicast ff00::/8
  if ((hextets[0] & 0xff00) === 0xff00) {
    return true;
  }
  // Documentation 2001:db8::/32
  if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) {
    return true;
  }
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  if (
    hextets.slice(0, 5).every((h) => h === 0) &&
    (hextets[5] === 0xffff || hextets[5] === 0x0000)
  ) {
    const embeddedOctets = [
      (hextets[6] >> 8) & 0xff,
      hextets[6] & 0xff,
      (hextets[7] >> 8) & 0xff,
      hextets[7] & 0xff,
    ];
    return isUnsafeIpv4Bytes(embeddedOctets);
  }
  // 6to4 2002::/16 embedded IPv4
  if (hextets[0] === 0x2002) {
    const embeddedOctets = [
      (hextets[1] >> 8) & 0xff,
      hextets[1] & 0xff,
      (hextets[2] >> 8) & 0xff,
      hextets[2] & 0xff,
    ];
    return isUnsafeIpv4Bytes(embeddedOctets);
  }

  return false;
}

/**
 * Early client-side check matching backend filter-list URL hardening rules.
 * Backend schema validation remains authoritative.
 */
export function isValidSubscriptionUrl(rawUrl: string): boolean {
  const cleaned = rawUrl.trim();
  if (
    !cleaned ||
    cleaned.length > MAX_FILTER_LIST_URL_LENGTH ||
    /[\s\x00-\x1f\x7f]/.test(cleaned)
  ) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") {
    return false;
  }

  const authority = cleaned.slice("https://".length).split(/[/?#]/, 1)[0];
  if (
    !authority ||
    authority.includes("@") ||
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    authority.endsWith(":") ||
    parsed.port === "0"
  ) {
    return false;
  }

  const rawHost = parsed.hostname.toLowerCase();
  if (!rawHost || rawHost.includes("%")) {
    return false;
  }

  const isBracketedIpv6 = rawHost.startsWith("[") && rawHost.endsWith("]");
  const host = (isBracketedIpv6 ? rawHost.slice(1, -1) : rawHost).replace(
    /\.$/,
    ""
  );
  if (!host) {
    return false;
  }

  if (isBracketedIpv6 || host.includes(":")) {
    return !isUnsafeIpv6(host);
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    const octets = host.split(".").map(Number);
    return !isUnsafeIpv4Bytes(octets);
  }

  if (
    LOCAL_HOSTNAMES.has(host) ||
    LOCAL_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))
  ) {
    return false;
  }

  if (host.length > 253) {
    return false;
  }

  const labels = host.split(".");
  return (
    labels.length >= 2 &&
    labels.every((label) => HOST_LABEL_PATTERN.test(label)) &&
    HOST_TLD_PATTERN.test(labels[labels.length - 1])
  );
}

/**
 * Filter List Subscription Management dashboard section.
 *
 * Manages external blocklist and allowlist subscription URLs through FastAPI's
 * `/api/v1/dns/lists` endpoints while keeping state isolated, preserving
 * previously loaded entries on failed refreshes/mutations, and leaving Gravity
 * refreshes explicit and manual.
 */
export const DnsFilterListsSection: React.FC = () => {
  const [lists, setLists] = useState<FilterList[] | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [listError, setListError] = useState<string | null>(null);

  // Add subscription form inputs
  const [addressInput, setAddressInput] = useState<string>("");
  const [typeInput, setTypeInput] = useState<FilterListType>("block");
  const [commentInput, setCommentInput] = useState<string>("");
  const [enabledInput, setEnabledInput] = useState<boolean>(true);

  // Mutation & inline row edit/confirm state
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [updatingKey, setUpdatingKey] = useState<string | null>(null);
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [editCommentInput, setEditCommentInput] = useState<string>("");
  const [pendingDeleteKey, setPendingDeleteKey] = useState<string | null>(null);
  const [deletingKey, setDeletingKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  // Synchronous guards against duplicate submissions and stale overlapping fetches
  const latestRequestIdRef = useRef<number>(0);
  const submittingRef = useRef<boolean>(false);
  const updatingRef = useRef<boolean>(false);
  const deletingRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  const loadLists = useCallback(async () => {
    const requestId = ++latestRequestIdRef.current;
    setLoading(true);
    setListError(null);

    try {
      const response = await fetchFilterLists();
      if (!isMountedRef.current || requestId !== latestRequestIdRef.current) {
        return;
      }
      setLists(response.lists);
    } catch (err) {
      if (!isMountedRef.current || requestId !== latestRequestIdRef.current) {
        return;
      }
      setListError(
        extractErrorMessage(err, "Failed to load filter list subscriptions.")
      );
    } finally {
      if (isMountedRef.current && requestId === latestRequestIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    loadLists();

    return () => {
      isMountedRef.current = false;
    };
  }, [loadLists]);

  function handleRefresh() {
    setActionError(null);
    setActionSuccess(null);
    setPendingDeleteKey(null);
    setEditingKey(null);
    setEditCommentInput("");
    loadLists();
  }

  async function handleAddSubscription(event: React.FormEvent) {
    event.preventDefault();
    if (submittingRef.current || updatingRef.current || deletingRef.current) {
      return;
    }

    const trimmedAddress = addressInput.trim();
    const trimmedComment = commentInput.trim();
    setActionError(null);
    setActionSuccess(null);

    if (!trimmedAddress || !isValidSubscriptionUrl(trimmedAddress)) {
      setActionError(
        "Please enter a valid public https:// filter list URL."
      );
      return;
    }

    submittingRef.current = true;
    setSubmitting(true);

    try {
      const created = await addFilterList({
        address: trimmedAddress,
        type: typeInput,
        comment: trimmedComment || undefined,
        enabled: enabledInput,
      });
      if (!isMountedRef.current) {
        return;
      }

      setAddressInput("");
      setCommentInput("");
      setTypeInput("block");
      setEnabledInput(true);
      setActionSuccess(
        `Added ${created.type} list "${created.address}". Run Update Gravity when ready to apply list changes.`
      );
      await loadLists();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to add ${typeInput} list "${trimmedAddress}".`
        )
      );
    } finally {
      submittingRef.current = false;
      if (isMountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  async function handleToggleEnabled(item: FilterList) {
    if (updatingRef.current || submittingRef.current || deletingRef.current) {
      return;
    }

    const rowKey = makeListKey(item.type, item.address);
    updatingRef.current = true;
    setUpdatingKey(rowKey);
    setPendingDeleteKey(null);
    setActionError(null);
    setActionSuccess(null);

    try {
      // Send only `enabled` so Pi-hole preserves existing comment and groups.
      const updated = await updateFilterList({
        address: item.address,
        type: item.type,
        enabled: !item.enabled,
      });
      if (!isMountedRef.current) {
        return;
      }

      setActionSuccess(
        `${updated.enabled ? "Enabled" : "Disabled"} ${updated.type} list "${updated.address}".`
      );
      await loadLists();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to update "${item.address}" status.`
        )
      );
    } finally {
      updatingRef.current = false;
      if (isMountedRef.current) {
        setUpdatingKey(null);
      }
    }
  }

  function handleStartEdit(item: FilterList) {
    const rowKey = makeListKey(item.type, item.address);
    setActionError(null);
    setActionSuccess(null);
    setPendingDeleteKey(null);
    setEditingKey(rowKey);
    setEditCommentInput(item.comment ?? "");
  }

  async function handleSaveComment(event: React.FormEvent, item: FilterList) {
    event.preventDefault();
    if (updatingRef.current || submittingRef.current || deletingRef.current) {
      return;
    }

    const rowKey = makeListKey(item.type, item.address);
    updatingRef.current = true;
    setUpdatingKey(rowKey);
    setActionError(null);
    setActionSuccess(null);

    try {
      // Send only `comment` so Pi-hole preserves `enabled` and `groups`.
      const updated = await updateFilterList({
        address: item.address,
        type: item.type,
        comment: editCommentInput,
      });
      if (!isMountedRef.current) {
        return;
      }

      setEditingKey(null);
      setEditCommentInput("");
      setActionSuccess(
        `Updated comment for ${updated.type} list "${updated.address}".`
      );
      await loadLists();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to update comment for "${item.address}".`
        )
      );
    } finally {
      updatingRef.current = false;
      if (isMountedRef.current) {
        setUpdatingKey(null);
      }
    }
  }

  async function handleConfirmDelete(item: FilterList) {
    if (deletingRef.current || submittingRef.current || updatingRef.current) {
      return;
    }

    const rowKey = makeListKey(item.type, item.address);
    deletingRef.current = true;
    setDeletingKey(rowKey);
    setActionError(null);
    setActionSuccess(null);

    try {
      await removeFilterList({ address: item.address, type: item.type });
      if (!isMountedRef.current) {
        return;
      }

      setPendingDeleteKey(null);
      setActionSuccess(`Removed ${item.type} list "${item.address}".`);
      await loadLists();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setPendingDeleteKey(null);
      setActionError(
        extractErrorMessage(err, `Failed to remove "${item.address}".`)
      );
    } finally {
      deletingRef.current = false;
      if (isMountedRef.current) {
        setDeletingKey(null);
      }
    }
  }

  const isMutating =
    submitting || updatingKey !== null || deletingKey !== null;

  return (
    <section className="section" aria-busy={loading || isMutating}>
      <div className="section-header">
        <div>
          <h2>Filter List Subscriptions</h2>
          <p className="muted section-subtitle">
            Subscribe Pi-hole to external blocklist or allowlist URLs. Changes apply on your next manual Gravity update.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          disabled={loading || isMutating}
          onClick={handleRefresh}
        >
          {loading && lists !== null ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      <form
        className="filter-list-form"
        onSubmit={handleAddSubscription}
        noValidate
      >
        <label className="form-field query-filter-field">
          <span>Subscription URL</span>
          <input
            type="url"
            placeholder="https://example.com/hosts.txt"
            value={addressInput}
            disabled={submitting}
            required
            onChange={(e) => setAddressInput(e.target.value)}
          />
        </label>

        <label className="form-field query-filter-field">
          <span>List Type</span>
          <select
            value={typeInput}
            disabled={submitting}
            onChange={(e) => setTypeInput(e.target.value as FilterListType)}
          >
            <option value="block">Blocklist</option>
            <option value="allow">Allowlist</option>
          </select>
        </label>

        <label className="form-field query-filter-field">
          <span>Comment (optional)</span>
          <input
            type="text"
            placeholder="Optional description"
            value={commentInput}
            disabled={submitting}
            maxLength={200}
            onChange={(e) => setCommentInput(e.target.value)}
          />
        </label>

        <label className="checkbox-field">
          <input
            type="checkbox"
            checked={enabledInput}
            disabled={submitting}
            onChange={(e) => setEnabledInput(e.target.checked)}
          />
          <span>Enabled</span>
        </label>

        <div className="query-filter-actions">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isMutating}
          >
            {submitting ? "Adding..." : "Add Subscription"}
          </button>
        </div>
      </form>

      {actionSuccess && (
        <div className="alert-info" role="status">
          {actionSuccess}
        </div>
      )}

      {actionError && (
        <div className="alert-error" role="alert">
          {actionError}
        </div>
      )}

      {listError && (
        <div className="alert-error" role="alert">
          Filter lists error: {listError}
        </div>
      )}

      {loading && lists === null && (
        <p className="muted">Loading filter list subscriptions...</p>
      )}

      {lists !== null && lists.length === 0 && !loading && (
        <div className="empty-state">
          <p className="muted">No filter list subscriptions configured yet.</p>
        </div>
      )}

      {lists !== null && lists.length > 0 && (
        <div className="table-scroll">
          <table className="query-table">
            <thead>
              <tr>
                <th scope="col">Subscription URL</th>
                <th scope="col">Type</th>
                <th scope="col">Comment</th>
                <th scope="col">Groups</th>
                <th scope="col">Status</th>
                <th scope="col" className="stats-cell-count">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {lists.map((item) => {
                const rowKey = makeListKey(item.type, item.address);
                const isEditingThis = editingKey === rowKey;
                const isUpdatingThis = updatingKey === rowKey;
                const isConfirming = pendingDeleteKey === rowKey;
                const isDeletingThis = deletingKey === rowKey;

                return (
                  <tr key={rowKey}>
                    <td className="query-cell-domain url-cell">
                      {item.address}
                    </td>
                    <td>
                      <span
                        className={`status-pill ${
                          item.type === "block"
                            ? "status-pill--blocked"
                            : "status-pill--allowed"
                        }`}
                      >
                        {item.type === "block" ? "Block" : "Allow"}
                      </span>
                    </td>
                    <td>
                      {isEditingThis ? (
                        <form
                          className="rule-comment-edit-form"
                          onSubmit={(e) => handleSaveComment(e, item)}
                        >
                          <input
                            type="text"
                            className="rule-comment-input"
                            aria-label={`Edit comment for ${item.address}`}
                            value={editCommentInput}
                            maxLength={200}
                            disabled={isMutating}
                            placeholder="Optional comment"
                            onChange={(e) =>
                              setEditCommentInput(e.target.value)
                            }
                          />
                          <div className="rule-comment-edit-actions">
                            <button
                              type="submit"
                              className="btn btn-primary btn-sm"
                              disabled={isMutating}
                              aria-label={`Save comment for ${item.address}`}
                            >
                              {isUpdatingThis ? "Saving..." : "Save"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isMutating}
                              aria-label={`Cancel edit for ${item.address}`}
                              onClick={() => {
                                setEditingKey(null);
                                setEditCommentInput("");
                              }}
                            >
                              Cancel
                            </button>
                          </div>
                        </form>
                      ) : (
                        <span className={item.comment ? undefined : "muted"}>
                          {item.comment || "—"}
                        </span>
                      )}
                    </td>
                    <td className="query-cell-nowrap">
                      {item.groups.length > 0 ? item.groups.join(", ") : "None"}
                    </td>
                    <td>
                      <span
                        className={`status-pill ${
                          item.enabled
                            ? "status-pill--allowed"
                            : "status-pill--unknown"
                        }`}
                      >
                        {item.enabled ? "Enabled" : "Disabled"}
                      </span>
                    </td>
                    <td className="stats-cell-count">
                      {isConfirming ? (
                        <div className="rule-delete-confirm">
                          <span className="muted rule-confirm-label">
                            Delete?
                          </span>
                          <button
                            type="button"
                            className="btn btn-warn btn-sm"
                            disabled={isMutating}
                            aria-label={`Confirm delete ${item.address}`}
                            onClick={() => handleConfirmDelete(item)}
                          >
                            {isDeletingThis ? "Deleting..." : "Confirm"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isMutating}
                            onClick={() => setPendingDeleteKey(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="rule-row-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isMutating}
                            aria-label={`${
                              item.enabled ? "Disable" : "Enable"
                            } ${item.address}`}
                            onClick={() => handleToggleEnabled(item)}
                          >
                            {isUpdatingThis && !isEditingThis
                              ? "Updating..."
                              : item.enabled
                                ? "Disable"
                                : "Enable"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isMutating || isEditingThis}
                            aria-label={`Edit ${item.address}`}
                            onClick={() => handleStartEdit(item)}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isMutating}
                            aria-label={`Delete ${item.address}`}
                            onClick={() => {
                              setActionError(null);
                              setActionSuccess(null);
                              setEditingKey(null);
                              setEditCommentInput("");
                              setPendingDeleteKey(rowKey);
                            }}
                          >
                            Delete
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
