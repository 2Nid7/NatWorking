import React, { useCallback, useEffect, useRef, useState } from "react";
import { addDomainRule, fetchDnsQueries } from "../api/dnsApi";
import type {
  AttributedDNSQuery,
  DNSQueryEntry,
  DomainRuleRouteType,
} from "../types/dns";

export const DEFAULT_QUERY_LIMIT = 50;

// Matches backend `validate_domain_value` rules without modifying the queried string.
const EXACT_DOMAIN_PATTERN =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function isActionableDomain(rawDomain: string): boolean {
  const cleaned = rawDomain.trim();
  if (!cleaned || cleaned.toLowerCase() === "unknown") {
    return false;
  }
  const withoutTrailingDot = cleaned.endsWith(".")
    ? cleaned.slice(0, -1)
    : cleaned;
  return EXACT_DOMAIN_PATTERN.test(withoutTrailingDot);
}

interface QuickActionState {
  rowKey: string;
  domain: string;
  ruleType: DomainRuleRouteType;
}

interface DnsQueryLogSectionProps {
  /** Invoked after a quick Block/Allow action succeeds so domain lists can refresh. */
  onDomainRuleChanged?: () => void;
}

/**
 * Pi-hole v6 status values that indicate a query was blocked by filtering rules.
 */
export const BLOCKED_QUERY_STATUSES: ReadonlySet<string> = new Set([
  "GRAVITY",
  "REGEX",
  "DENYLIST",
  "GRAVITY_CNAME",
  "REGEX_CNAME",
  "DENYLIST_CNAME",
  "EXTERNAL_BLOCKED_IP",
  "EXTERNAL_BLOCKED_NULL",
  "EXTERNAL_BLOCKED_NXRA",
  "EXTERNAL_BLOCKED_EDE15",
]);

/**
 * Pi-hole v6 status values that indicate a query was resolved or permitted.
 */
export const ALLOWED_QUERY_STATUSES: ReadonlySet<string> = new Set([
  "FORWARDED",
  "CACHE",
  "CACHE_STALE",
  "SPECIAL_DOMAIN",
]);

const PIHOLE_STATUS_FILTER_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "FORWARDED", label: "FORWARDED (Allowed)" },
  { value: "CACHE", label: "CACHE (Allowed)" },
  { value: "CACHE_STALE", label: "CACHE_STALE (Allowed)" },
  { value: "SPECIAL_DOMAIN", label: "SPECIAL_DOMAIN (Allowed)" },
  { value: "GRAVITY", label: "GRAVITY (Blocked)" },
  { value: "REGEX", label: "REGEX (Blocked)" },
  { value: "DENYLIST", label: "DENYLIST (Blocked)" },
  { value: "GRAVITY_CNAME", label: "GRAVITY_CNAME (Blocked)" },
  { value: "REGEX_CNAME", label: "REGEX_CNAME (Blocked)" },
  { value: "DENYLIST_CNAME", label: "DENYLIST_CNAME (Blocked)" },
  { value: "EXTERNAL_BLOCKED_IP", label: "EXTERNAL_BLOCKED_IP (Blocked)" },
  { value: "EXTERNAL_BLOCKED_NULL", label: "EXTERNAL_BLOCKED_NULL (Blocked)" },
  { value: "EXTERNAL_BLOCKED_NXRA", label: "EXTERNAL_BLOCKED_NXRA (Blocked)" },
  { value: "EXTERNAL_BLOCKED_EDE15", label: "EXTERNAL_BLOCKED_EDE15 (Blocked)" },
];

interface QueryFilters {
  domain: string;
  status: string;
  clientIp: string;
}

const EMPTY_FILTERS: QueryFilters = {
  domain: "",
  status: "",
  clientIp: "",
};

type QueryStatusCategory = "blocked" | "allowed" | "unknown";

interface ClassifiedStatus {
  category: QueryStatusCategory;
  badgeText: string;
  rawStatus: string | null;
}

/**
 * Classify a Pi-hole status string as Blocked, Allowed, or an unrecognized raw status.
 *
 * Unknown status strings are kept verbatim without guessing Allowed/Blocked.
 */
function classifyQueryStatus(statusValue: string): ClassifiedStatus {
  const trimmed = statusValue.trim();
  const normalized = trimmed.toUpperCase();

  if (BLOCKED_QUERY_STATUSES.has(normalized)) {
    return {
      category: "blocked",
      badgeText: "Blocked",
      rawStatus: normalized,
    };
  }

  if (ALLOWED_QUERY_STATUSES.has(normalized)) {
    return {
      category: "allowed",
      badgeText: "Allowed",
      rawStatus: normalized,
    };
  }

  const fallback = trimmed || "UNKNOWN";
  return {
    category: "unknown",
    badgeText: fallback,
    rawStatus: null,
  };
}

/**
 * Format client identity for display, preferring attributed device info when present
 * and falling back gracefully to raw Pi-hole `client_name` / `client_ip`.
 */
function formatClientInfo(query: DNSQueryEntry | AttributedDNSQuery): {
  primary: string;
  secondary: string | null;
} {
  const attributedDevice = "device" in query ? query.device : null;

  if (attributedDevice) {
    return {
      primary: attributedDevice.name,
      secondary: query.client_ip ?? query.client_name,
    };
  }

  if (query.client_name && query.client_ip && query.client_name !== query.client_ip) {
    return {
      primary: query.client_name,
      secondary: query.client_ip,
    };
  }

  if (query.client_name) {
    return { primary: query.client_name, secondary: null };
  }

  if (query.client_ip) {
    return { primary: query.client_ip, secondary: null };
  }

  return { primary: "Unknown client", secondary: null };
}

/**
 * Format an ISO-8601 UTC timestamp string for readable local display.
 */
function formatTimestamp(rawTimestamp: string | null): string {
  if (!rawTimestamp) {
    return "—";
  }
  const parsed = new Date(rawTimestamp);
  if (Number.isNaN(parsed.getTime())) {
    return rawTimestamp;
  }
  return parsed.toLocaleString();
}

/**
 * Recent DNS Query Logs dashboard section.
 *
 * Fetches paginated Pi-hole query logs directly through FastAPI with
 * `include_attribution=false` so query logs remain operational without PostgreSQL.
 * Supports server-side domain/status/client-IP filtering and offset pagination
 * with page-1 cursor pinning to prevent live query drift between pages.
 */
export const DnsQueryLogSection: React.FC<DnsQueryLogSectionProps> = ({
  onDomainRuleChanged,
}) => {
  const [queries, setQueries] = useState<Array<DNSQueryEntry | AttributedDNSQuery>>([]);
  const [totalRecords, setTotalRecords] = useState<number>(0);
  const [filteredRecords, setFilteredRecords] = useState<number>(0);
  const [offset, setOffset] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Quick Block/Allow inline confirmation, submission lock, and feedback
  const [pendingQuickAction, setPendingQuickAction] =
    useState<QuickActionState | null>(null);
  const [submittingQuickAction, setSubmittingQuickAction] =
    useState<QuickActionState | null>(null);
  const [quickActionError, setQuickActionError] = useState<string | null>(null);
  const [quickActionSuccess, setQuickActionSuccess] = useState<string | null>(
    null
  );
  const quickActionInFlightRef = useRef<string | null>(null);

  // Separate draft form inputs from the currently active server-side filters.
  const [domainInput, setDomainInput] = useState<string>("");
  const [statusInput, setStatusInput] = useState<string>("");
  const [clientIpInput, setClientIpInput] = useState<string>("");
  const [appliedFilters, setAppliedFilters] = useState<QueryFilters>(EMPTY_FILTERS);

  // Pin page 1's Pi-hole cursor across Next/Previous navigation and track page offsets.
  const pinnedCursorRef = useRef<number | null>(null);
  const offsetHistoryRef = useRef<number[]>([]);
  // Guard against overlapping async fetches overwriting newer UI state or clearing loading.
  const latestRequestIdRef = useRef<number>(0);
  const isMountedRef = useRef<boolean>(true);

  const loadQueries = useCallback(
    async (options: {
      targetOffset: number;
      filters: QueryFilters;
      cursorToSend: number | null;
      resetCursorSnapshot: boolean;
    }) => {
      const requestId = ++latestRequestIdRef.current;
      setLoading(true);
      setError(null);

      try {
        const response = await fetchDnsQueries({
          limit: DEFAULT_QUERY_LIMIT,
          offset: options.targetOffset,
          domain: options.filters.domain || undefined,
          status: options.filters.status || undefined,
          client_ip: options.filters.clientIp || undefined,
          cursor: options.cursorToSend ?? undefined,
          include_attribution: false,
        });

        if (!isMountedRef.current || requestId !== latestRequestIdRef.current) {
          return;
        }

        // Capture the first page's cursor as a snapshot anchor when starting at page 1.
        if (options.resetCursorSnapshot) {
          pinnedCursorRef.current = response.cursor;
        }

        setQueries(response.queries);
        setTotalRecords(response.total_records);
        setFilteredRecords(response.filtered_records);
        setOffset(options.targetOffset);
        setHasLoadedOnce(true);
      } catch (err) {
        if (!isMountedRef.current || requestId !== latestRequestIdRef.current) {
          return;
        }

        setError(
          err instanceof Error ? err.message : "Failed to load recent DNS queries."
        );
        setHasLoadedOnce(true);
      } finally {
        if (isMountedRef.current && requestId === latestRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    isMountedRef.current = true;
    loadQueries({
      targetOffset: 0,
      filters: EMPTY_FILTERS,
      cursorToSend: null,
      resetCursorSnapshot: true,
    });

    return () => {
      isMountedRef.current = false;
    };
  }, [loadQueries]);

  function handleApplyFilters(event: React.FormEvent) {
    event.preventDefault();
    const nextFilters: QueryFilters = {
      domain: domainInput.trim(),
      status: statusInput.trim(),
      clientIp: clientIpInput.trim(),
    };

    // Reset pagination and pinned snapshot cursor whenever filter criteria change.
    offsetHistoryRef.current = [];
    pinnedCursorRef.current = null;
    setPendingQuickAction(null);
    setAppliedFilters(nextFilters);

    loadQueries({
      targetOffset: 0,
      filters: nextFilters,
      cursorToSend: null,
      resetCursorSnapshot: true,
    });
  }

  function handleClearFilters() {
    setDomainInput("");
    setStatusInput("");
    setClientIpInput("");
    offsetHistoryRef.current = [];
    pinnedCursorRef.current = null;
    setPendingQuickAction(null);
    setAppliedFilters(EMPTY_FILTERS);

    loadQueries({
      targetOffset: 0,
      filters: EMPTY_FILTERS,
      cursorToSend: null,
      resetCursorSnapshot: true,
    });
  }

  function handleRefresh() {
    // Refresh starts from the newest page and obtains a fresh cursor snapshot.
    offsetHistoryRef.current = [];
    pinnedCursorRef.current = null;
    setPendingQuickAction(null);
    setQuickActionError(null);
    setQuickActionSuccess(null);

    loadQueries({
      targetOffset: 0,
      filters: appliedFilters,
      cursorToSend: null,
      resetCursorSnapshot: true,
    });
  }

  function handleNextPage() {
    if (loading || queries.length === 0 || offset + queries.length >= filteredRecords) {
      return;
    }

    setPendingQuickAction(null);
    offsetHistoryRef.current = [...offsetHistoryRef.current, offset];
    const nextOffset = offset + queries.length;

    loadQueries({
      targetOffset: nextOffset,
      filters: appliedFilters,
      cursorToSend: pinnedCursorRef.current,
      resetCursorSnapshot: false,
    });
  }

  function handlePreviousPage() {
    if (loading || offset === 0) {
      return;
    }

    setPendingQuickAction(null);
    const previousHistory = [...offsetHistoryRef.current];
    const previousOffset =
      previousHistory.length > 0
        ? (previousHistory.pop() as number)
        : Math.max(0, offset - DEFAULT_QUERY_LIMIT);
    offsetHistoryRef.current = previousHistory;

    loadQueries({
      targetOffset: previousOffset,
      filters: appliedFilters,
      cursorToSend: pinnedCursorRef.current,
      resetCursorSnapshot: false,
    });
  }

  async function handleConfirmQuickAction(action: QuickActionState) {
    const trimmedDomain = action.domain.trim();
    const lockKey = `${action.ruleType}:${trimmedDomain.toLowerCase()}`;
    if (quickActionInFlightRef.current !== null || !isActionableDomain(trimmedDomain)) {
      return;
    }

    quickActionInFlightRef.current = lockKey;
    setSubmittingQuickAction(action);
    setQuickActionError(null);
    setQuickActionSuccess(null);

    try {
      const created = await addDomainRule(action.ruleType, {
        domain: trimmedDomain,
      });
      if (!isMountedRef.current) {
        return;
      }

      setPendingQuickAction(null);
      setQuickActionSuccess(
        action.ruleType === "block"
          ? `Added "${created.domain}" to the blocklist.`
          : `Added "${created.domain}" to the allowlist.`
      );
      onDomainRuleChanged?.();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setPendingQuickAction(null);
      setQuickActionError(
        err instanceof Error
          ? err.message
          : `Failed to ${action.ruleType} "${trimmedDomain}".`
      );
    } finally {
      quickActionInFlightRef.current = null;
      if (isMountedRef.current) {
        setSubmittingQuickAction(null);
      }
    }
  }

  const hasActiveFilters = Boolean(
    appliedFilters.domain || appliedFilters.status || appliedFilters.clientIp
  );
  const isPreviousDisabled = loading || offset === 0;
  const isNextDisabled =
    loading || queries.length === 0 || offset + queries.length >= filteredRecords;

  const rangeStart = queries.length > 0 ? offset + 1 : 0;
  const rangeEnd = offset + queries.length;

  return (
    <section className="section" aria-busy={loading}>
      <div className="section-header">
        <div>
          <h2>Recent DNS Query Logs</h2>
          <p className="muted section-subtitle">
            Inspect live DNS requests processed by Pi-hole and filter by domain, status, or client IP.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={loading}
          onClick={handleRefresh}
        >
          {loading && hasLoadedOnce ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      <form className="query-filter-form" onSubmit={handleApplyFilters}>
        <label className="form-field query-filter-field">
          <span>Domain</span>
          <input
            type="text"
            placeholder="e.g. example.com"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
          />
        </label>

        <label className="form-field query-filter-field">
          <span>Status</span>
          <select
            value={statusInput}
            onChange={(e) => setStatusInput(e.target.value)}
          >
            {PIHOLE_STATUS_FILTER_OPTIONS.map((option) => (
              <option key={option.value || "ALL"} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>

        <label className="form-field query-filter-field">
          <span>Client IP</span>
          <input
            type="text"
            placeholder="e.g. 192.168.1.50"
            value={clientIpInput}
            onChange={(e) => setClientIpInput(e.target.value)}
          />
        </label>

        <div className="query-filter-actions">
          <button type="submit" className="btn btn-primary">
            Apply Filters
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={handleClearFilters}
          >
            Clear Filters
          </button>
        </div>
      </form>

      {quickActionSuccess && (
        <div className="alert-info" role="status">
          {quickActionSuccess}
        </div>
      )}

      {quickActionError && (
        <div className="alert-error" role="alert">
          Quick rule error: {quickActionError}
        </div>
      )}

      {error && (
        <div className="alert-error" role="alert">
          DNS query log error: {error}
        </div>
      )}

      {loading && !hasLoadedOnce && (
        <p className="muted">Loading recent DNS queries...</p>
      )}

      {hasLoadedOnce && !loading && !error && queries.length === 0 && (
        <div className="empty-state">
          <p className="muted">
            {hasActiveFilters
              ? "No DNS queries match the current filters."
              : "No recent DNS queries recorded yet."}
          </p>
        </div>
      )}

      {queries.length > 0 && (
        <div className="table-scroll">
          <table className="query-table">
            <thead>
              <tr>
                <th scope="col">Timestamp</th>
                <th scope="col">Domain</th>
                <th scope="col">Query Type</th>
                <th scope="col">Client</th>
                <th scope="col">Status</th>
                <th scope="col" className="stats-cell-count">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {queries.map((query, index) => {
                const statusInfo = classifyQueryStatus(query.status);
                const clientInfo = formatClientInfo(query);
                const rowKey =
                  query.query_id !== null
                    ? `id-${query.query_id}-${index}`
                    : `row-${offset}-${index}-${query.domain}`;
                const actionable = isActionableDomain(query.domain);
                const isConfirming = pendingQuickAction?.rowKey === rowKey;
                const isSubmittingAny = submittingQuickAction !== null;
                const isSubmittingRow = submittingQuickAction?.rowKey === rowKey;

                return (
                  <tr key={rowKey}>
                    <td className="query-cell-nowrap">
                      {formatTimestamp(query.timestamp)}
                    </td>
                    <td className="query-cell-domain">{query.domain}</td>
                    <td>
                      <span className="query-type-tag">{query.query_type}</span>
                    </td>
                    <td>
                      <div className="query-client">
                        <span>{clientInfo.primary}</span>
                        {clientInfo.secondary && (
                          <span className="query-client-sub">
                            {clientInfo.secondary}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div className="query-status">
                        <span
                          className={`status-pill status-pill--${statusInfo.category}`}
                        >
                          {statusInfo.badgeText}
                        </span>
                        {statusInfo.rawStatus && (
                          <span className="query-status-raw">
                            {statusInfo.rawStatus}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="stats-cell-count">
                      {!actionable ? (
                        <span className="muted">—</span>
                      ) : isConfirming && pendingQuickAction ? (
                        <div className="rule-delete-confirm">
                          <span className="muted rule-confirm-label">
                            {pendingQuickAction.ruleType === "block"
                              ? `Block ${query.domain}?`
                              : `Allow ${query.domain}?`}
                          </span>
                          <button
                            type="button"
                            className={`btn btn-sm ${
                              pendingQuickAction.ruleType === "block"
                                ? "btn-warn"
                                : "btn-primary"
                            }`}
                            disabled={isSubmittingAny}
                            aria-label={`Confirm ${pendingQuickAction.ruleType} ${query.domain}`}
                            onClick={() =>
                              handleConfirmQuickAction(pendingQuickAction)
                            }
                          >
                            {isSubmittingRow ? "Saving..." : "Confirm"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isSubmittingAny}
                            aria-label={`Cancel ${pendingQuickAction.ruleType} ${query.domain}`}
                            onClick={() => setPendingQuickAction(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="rule-row-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isSubmittingAny}
                            aria-label={`Block ${query.domain}`}
                            onClick={() => {
                              setQuickActionError(null);
                              setQuickActionSuccess(null);
                              setPendingQuickAction({
                                rowKey,
                                domain: query.domain,
                                ruleType: "block",
                              });
                            }}
                          >
                            Block
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={isSubmittingAny}
                            aria-label={`Allow ${query.domain}`}
                            onClick={() => {
                              setQuickActionError(null);
                              setQuickActionSuccess(null);
                              setPendingQuickAction({
                                rowKey,
                                domain: query.domain,
                                ruleType: "allow",
                              });
                            }}
                          >
                            Allow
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

      {hasLoadedOnce && (!error || queries.length > 0) && (
        <div className="pagination-bar">
          <span className="muted pagination-summary">
            {queries.length > 0
              ? `Showing ${rangeStart}–${rangeEnd} of ${filteredRecords.toLocaleString()} queries`
              : `Showing 0 of ${filteredRecords.toLocaleString()} queries`}
            {filteredRecords !== totalRecords
              ? ` (${totalRecords.toLocaleString()} total in window)`
              : ""}
          </span>

          <div className="button-row">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={isPreviousDisabled}
              onClick={handlePreviousPage}
            >
              Previous
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={isNextDisabled}
              onClick={handleNextPage}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </section>
  );
};
