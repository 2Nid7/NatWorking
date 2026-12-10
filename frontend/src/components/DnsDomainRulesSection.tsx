import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  addDomainRule,
  fetchDomainRules,
  removeDomainRule,
  updateDomainRule,
} from "../api/dnsApi";
import type { DomainRule, DomainRuleRouteType } from "../types/dns";

const TAB_LABELS: Record<DomainRuleRouteType, string> = {
  block: "Blocklist",
  allow: "Allowlist",
};

/**
 * Extract a clear error message from thrown API or network errors.
 */
function extractErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}

interface DnsDomainRulesSectionProps {
  /** Monotonic counter incremented when external actions (e.g. query logs) add a rule. */
  refreshTrigger?: number;
}

/**
 * Self-contained Domain Allowlist & Blocklist management section.
 *
 * Allows administrators to list, add, and delete exact domain rules across
 * Pi-hole's blocklist and allowlist endpoints while caching each tab's state
 * to avoid redundant fetches during tab switches and preserving prior rules on error.
 */
export const DnsDomainRulesSection: React.FC<DnsDomainRulesSectionProps> = ({
  refreshTrigger = 0,
}) => {
  const [activeTab, setActiveTab] = useState<DomainRuleRouteType>("block");

  const [rulesByType, setRulesByType] = useState<
    Record<DomainRuleRouteType, DomainRule[] | null>
  >({
    block: null,
    allow: null,
  });
  const [loadingByType, setLoadingByType] = useState<
    Record<DomainRuleRouteType, boolean>
  >({
    block: true,
    allow: false,
  });
  const [errorByType, setErrorByType] = useState<
    Record<DomainRuleRouteType, string | null>
  >({
    block: null,
    allow: null,
  });

  // Form inputs and mutation feedback state
  const [domainInput, setDomainInput] = useState<string>("");
  const [commentInput, setCommentInput] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [pendingDeleteDomain, setPendingDeleteDomain] = useState<string | null>(
    null
  );
  const [deletingDomain, setDeletingDomain] = useState<string | null>(null);
  const [editingCommentDomain, setEditingCommentDomain] = useState<string | null>(
    null
  );
  const [editCommentInput, setEditCommentInput] = useState<string>("");
  const [updatingDomain, setUpdatingDomain] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  // Track loaded tabs, synchronous mutation locks, and stale-response guards
  const loadedTabsRef = useRef<Record<DomainRuleRouteType, boolean>>({
    block: false,
    allow: false,
  });
  const requestIdsRef = useRef<Record<DomainRuleRouteType, number>>({
    block: 0,
    allow: 0,
  });
  const submittingRef = useRef<boolean>(false);
  const deletingRef = useRef<boolean>(false);
  const updatingRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  const loadRules = useCallback(async (ruleType: DomainRuleRouteType) => {
    const requestId = ++requestIdsRef.current[ruleType];
    setLoadingByType((prev) => ({ ...prev, [ruleType]: true }));
    setErrorByType((prev) => ({ ...prev, [ruleType]: null }));

    try {
      const response = await fetchDomainRules(ruleType);
      if (!isMountedRef.current || requestId !== requestIdsRef.current[ruleType]) {
        return;
      }
      loadedTabsRef.current[ruleType] = true;
      setRulesByType((prev) => ({ ...prev, [ruleType]: response.rules }));
    } catch (err) {
      if (!isMountedRef.current || requestId !== requestIdsRef.current[ruleType]) {
        return;
      }
      setErrorByType((prev) => ({
        ...prev,
        [ruleType]: extractErrorMessage(
          err,
          `Failed to load ${TAB_LABELS[ruleType].toLowerCase()} rules.`
        ),
      }));
    } finally {
      if (isMountedRef.current && requestId === requestIdsRef.current[ruleType]) {
        setLoadingByType((prev) => ({ ...prev, [ruleType]: false }));
      }
    }
  }, []);

  const prevRefreshTriggerRef = useRef<number>(refreshTrigger);

  useEffect(() => {
    isMountedRef.current = true;
    loadRules("block");

    return () => {
      isMountedRef.current = false;
    };
  }, [loadRules]);

  useEffect(() => {
    if (refreshTrigger === prevRefreshTriggerRef.current) {
      return;
    }
    prevRefreshTriggerRef.current = refreshTrigger;
    // Mark the inactive tab stale without fetching it eagerly, and reload the active tab.
    const inactiveTab: DomainRuleRouteType =
      activeTab === "block" ? "allow" : "block";
    loadedTabsRef.current[inactiveTab] = false;
    loadRules(activeTab);
  }, [refreshTrigger, activeTab, loadRules]);

  function handleSelectTab(nextTab: DomainRuleRouteType) {
    if (nextTab === activeTab) {
      return;
    }

    setActiveTab(nextTab);
    setPendingDeleteDomain(null);
    setEditingCommentDomain(null);
    setEditCommentInput("");
    setActionError(null);
    setActionSuccess(null);

    // Fetch only when the target tab has not yet been loaded cleanly.
    if (!loadedTabsRef.current[nextTab] && !loadingByType[nextTab]) {
      loadRules(nextTab);
    }
  }

  function handleRefresh() {
    setActionError(null);
    setActionSuccess(null);
    setPendingDeleteDomain(null);
    setEditingCommentDomain(null);
    setEditCommentInput("");
    loadRules(activeTab);
  }

  async function handleAddDomain(event: React.FormEvent) {
    event.preventDefault();
    if (submittingRef.current || deletingRef.current || updatingRef.current) {
      return;
    }

    const trimmedDomain = domainInput.trim();
    const trimmedComment = commentInput.trim();
    setActionError(null);
    setActionSuccess(null);

    if (!trimmedDomain) {
      setActionError("Please enter a domain name to add.");
      return;
    }

    const targetTab = activeTab;
    submittingRef.current = true;
    setSubmitting(true);

    try {
      const created = await addDomainRule(targetTab, {
        domain: trimmedDomain,
        comment: trimmedComment || undefined,
      });
      if (!isMountedRef.current) {
        return;
      }

      setDomainInput("");
      setCommentInput("");
      setActionSuccess(
        `Added "${created.domain}" to the ${TAB_LABELS[targetTab].toLowerCase()}.`
      );
      await loadRules(targetTab);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to add "${trimmedDomain}" to the ${TAB_LABELS[targetTab].toLowerCase()}.`
        )
      );
    } finally {
      submittingRef.current = false;
      if (isMountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  async function handleConfirmDelete(domain: string) {
    if (deletingRef.current || submittingRef.current || updatingRef.current) {
      return;
    }

    const targetTab = activeTab;
    deletingRef.current = true;
    setDeletingDomain(domain);
    setActionError(null);
    setActionSuccess(null);

    try {
      await removeDomainRule(targetTab, domain);
      if (!isMountedRef.current) {
        return;
      }

      setPendingDeleteDomain(null);
      setActionSuccess(
        `Removed "${domain}" from the ${TAB_LABELS[targetTab].toLowerCase()}.`
      );
      await loadRules(targetTab);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setPendingDeleteDomain(null);
      setActionError(
        extractErrorMessage(
          err,
          `Failed to remove "${domain}" from the ${TAB_LABELS[targetTab].toLowerCase()}.`
        )
      );
    } finally {
      deletingRef.current = false;
      if (isMountedRef.current) {
        setDeletingDomain(null);
      }
    }
  }

  async function handleToggleRule(rule: DomainRule) {
    if (updatingRef.current || submittingRef.current || deletingRef.current) {
      return;
    }

    const targetTab = activeTab;
    updatingRef.current = true;
    setUpdatingDomain(rule.domain);
    setPendingDeleteDomain(null);
    setActionError(null);
    setActionSuccess(null);

    try {
      // Send only `enabled` so the backend/Pi-hole preserves the rule comment.
      const updated = await updateDomainRule(targetTab, rule.domain, {
        enabled: !rule.enabled,
      });
      if (!isMountedRef.current) {
        return;
      }

      setActionSuccess(
        `${updated.enabled ? "Enabled" : "Disabled"} "${updated.domain}".`
      );
      await loadRules(targetTab);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to update "${rule.domain}" status.`
        )
      );
    } finally {
      updatingRef.current = false;
      if (isMountedRef.current) {
        setUpdatingDomain(null);
      }
    }
  }

  function handleStartEditComment(rule: DomainRule) {
    setActionError(null);
    setActionSuccess(null);
    setPendingDeleteDomain(null);
    setEditingCommentDomain(rule.domain);
    setEditCommentInput(rule.comment ?? "");
  }

  async function handleSaveComment(event: React.FormEvent, domain: string) {
    event.preventDefault();
    if (updatingRef.current || submittingRef.current || deletingRef.current) {
      return;
    }

    const targetTab = activeTab;
    updatingRef.current = true;
    setUpdatingDomain(domain);
    setActionError(null);
    setActionSuccess(null);

    try {
      // Send only `comment` so the backend/Pi-hole preserves `enabled`.
      const updated = await updateDomainRule(targetTab, domain, {
        comment: editCommentInput,
      });
      if (!isMountedRef.current) {
        return;
      }

      setEditingCommentDomain(null);
      setEditCommentInput("");
      setActionSuccess(`Updated comment for "${updated.domain}".`);
      await loadRules(targetTab);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setActionError(
        extractErrorMessage(
          err,
          `Failed to update comment for "${domain}".`
        )
      );
    } finally {
      updatingRef.current = false;
      if (isMountedRef.current) {
        setUpdatingDomain(null);
      }
    }
  }

  const currentRules = rulesByType[activeTab];
  const isTabLoading = loadingByType[activeTab];
  const tabError = errorByType[activeTab];
  const isMutating =
    submitting || deletingDomain !== null || updatingDomain !== null;
  const tabLabel = TAB_LABELS[activeTab];

  return (
    <section className="section" aria-busy={isTabLoading || isMutating}>
      <div className="section-header">
        <div>
          <h2>Domain Allowlist &amp; Blocklist</h2>
          <p className="muted section-subtitle">
            Manage exact domain rules enforced by Pi-hole across your local network.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          disabled={isTabLoading || isMutating}
          onClick={handleRefresh}
        >
          {isTabLoading && currentRules !== null ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Domain rule lists">
        {(["block", "allow"] as const).map((tabType) => (
          <button
            key={tabType}
            type="button"
            role="tab"
            id={`domain-tab-${tabType}`}
            aria-selected={activeTab === tabType}
            aria-controls="domain-rules-panel"
            className={`tab-btn ${activeTab === tabType ? "tab-btn--active" : ""}`}
            onClick={() => handleSelectTab(tabType)}
          >
            {TAB_LABELS[tabType]}
          </button>
        ))}
      </div>

      <div
        id="domain-rules-panel"
        role="tabpanel"
        aria-labelledby={`domain-tab-${activeTab}`}
      >
        <form
          className="domain-rule-form"
          onSubmit={handleAddDomain}
          noValidate
        >
          <label className="form-field query-filter-field">
            <span>Domain</span>
            <input
              type="text"
              placeholder={
                activeTab === "block"
                  ? "e.g. ads.example.com"
                  : "e.g. trusted.example.com"
              }
              value={domainInput}
              disabled={submitting}
              required
              onChange={(e) => setDomainInput(e.target.value)}
            />
          </label>

          <label className="form-field query-filter-field">
            <span>Comment (optional)</span>
            <input
              type="text"
              placeholder="Optional reason or note"
              value={commentInput}
              disabled={submitting}
              maxLength={200}
              onChange={(e) => setCommentInput(e.target.value)}
            />
          </label>

          <div className="query-filter-actions">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isMutating}
            >
              {submitting ? "Adding..." : `Add to ${tabLabel}`}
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

        {tabError && (
          <div className="alert-error" role="alert">
            {tabLabel} error: {tabError}
          </div>
        )}

        {isTabLoading && currentRules === null && (
          <p className="muted">
            Loading {tabLabel.toLowerCase()} rules...
          </p>
        )}

        {currentRules !== null && currentRules.length === 0 && !isTabLoading && (
          <div className="empty-state">
            <p className="muted">
              No exact domains in the {tabLabel.toLowerCase()} yet.
            </p>
          </div>
        )}

        {currentRules !== null && currentRules.length > 0 && (
          <div className="table-scroll">
            <table className="query-table">
              <thead>
                <tr>
                  <th scope="col">Domain</th>
                  <th scope="col">Comment</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="stats-cell-count">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {currentRules.map((rule) => {
                  const isConfirming = pendingDeleteDomain === rule.domain;
                  const isDeletingThis = deletingDomain === rule.domain;
                  const isEditingThis = editingCommentDomain === rule.domain;
                  const isUpdatingThis = updatingDomain === rule.domain;

                  return (
                    <tr key={`${rule.rule_type}-${rule.domain}`}>
                      <td className="query-cell-domain">{rule.domain}</td>
                      <td>
                        {isEditingThis ? (
                          <form
                            className="rule-comment-edit-form"
                            onSubmit={(e) => handleSaveComment(e, rule.domain)}
                          >
                            <input
                              type="text"
                              className="rule-comment-input"
                              aria-label={`Edit comment for ${rule.domain}`}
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
                                aria-label={`Save comment for ${rule.domain}`}
                              >
                                {isUpdatingThis ? "Saving..." : "Save"}
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                disabled={isMutating}
                                aria-label={`Cancel edit for ${rule.domain}`}
                                onClick={() => {
                                  setEditingCommentDomain(null);
                                  setEditCommentInput("");
                                }}
                              >
                                Cancel
                              </button>
                            </div>
                          </form>
                        ) : (
                          <span className={rule.comment ? undefined : "muted"}>
                            {rule.comment || "—"}
                          </span>
                        )}
                      </td>
                      <td>
                        <span
                          className={`status-pill ${
                            rule.enabled
                              ? "status-pill--allowed"
                              : "status-pill--unknown"
                          }`}
                        >
                          {rule.enabled ? "Enabled" : "Disabled"}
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
                              aria-label={`Confirm delete ${rule.domain}`}
                              onClick={() => handleConfirmDelete(rule.domain)}
                            >
                              {isDeletingThis ? "Deleting..." : "Confirm"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isMutating}
                              onClick={() => setPendingDeleteDomain(null)}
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
                                rule.enabled ? "Disable" : "Enable"
                              } ${rule.domain}`}
                              onClick={() => handleToggleRule(rule)}
                            >
                              {isUpdatingThis && !isEditingThis
                                ? "Updating..."
                                : rule.enabled
                                  ? "Disable"
                                  : "Enable"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isMutating || isEditingThis}
                              aria-label={`Edit ${rule.domain}`}
                              onClick={() => handleStartEditComment(rule)}
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={isMutating}
                              aria-label={`Delete ${rule.domain}`}
                              onClick={() => {
                                setActionError(null);
                                setActionSuccess(null);
                                setEditingCommentDomain(null);
                                setEditCommentInput("");
                                setPendingDeleteDomain(rule.domain);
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
      </div>
    </section>
  );
};
