import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  addFilterList,
  fetchFilterLists,
  removeFilterList,
  updateFilterList,
} from "../api/dnsApi";
import type { FilterList, FilterListType } from "../types/dns";

function makeListKey(listType: FilterListType, address: string): string {
  return `${listType}:${address}`;
}

function extractErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}

/**
 * Basic client-side sanity check matching backend's HTTP/HTTPS requirement
 * before sending subscription URLs over the network.
 */
function isValidSubscriptionUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      Boolean(parsed.hostname)
    );
  } catch {
    return false;
  }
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
        "Please enter a valid http:// or https:// filter list URL."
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
