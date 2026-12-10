import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchDnsStats,
  fetchTopClients,
  fetchTopDomains,
} from "../api/dnsApi";
import type {
  DNSStatsResponse,
  DNSTopClientItem,
  DNSTopClientsResponse,
  DNSTopDomainItem,
  DNSTopDomainsResponse,
} from "../types/dns";
import { StatusCard } from "./StatusCard";

export const DEFAULT_TOP_COUNT = 10;

/**
 * Extract a readable message from a rejected Promise reason.
 */
function extractErrorMessage(reason: unknown, fallback: string): string {
  if (reason instanceof Error && reason.message.trim().length > 0) {
    return reason.message;
  }
  return fallback;
}

/**
 * Format a top client entry with `name` as primary text when nonblank, falling back
 * to `ip` when `name` is null or whitespace-only.
 */
function formatTopClient(client: DNSTopClientItem): {
  primary: string;
  secondary: string | null;
} {
  const trimmedName = typeof client.name === "string" ? client.name.trim() : "";
  const trimmedIp = typeof client.ip === "string" ? client.ip.trim() : "";

  if (trimmedName.length > 0) {
    return {
      primary: trimmedName,
      secondary: trimmedIp.length > 0 && trimmedIp !== trimmedName ? trimmedIp : null,
    };
  }

  if (trimmedIp.length > 0) {
    return { primary: trimmedIp, secondary: null };
  }

  return { primary: "Unknown client", secondary: null };
}

interface TopDomainPanelProps {
  title: string;
  countHeader: string;
  items: DNSTopDomainItem[];
  emptyMessage: string;
}

/**
 * Reusable ranked table panel for permitted or blocked top domains.
 */
const TopDomainPanel: React.FC<TopDomainPanelProps> = ({
  title,
  countHeader,
  items,
  emptyMessage,
}) => {
  return (
    <div className="stats-panel">
      <h3 className="stats-panel__title">{title}</h3>
      {items.length === 0 ? (
        <div className="empty-state">
          <p className="muted">{emptyMessage}</p>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="query-table">
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Domain</th>
                <th scope="col" className="stats-cell-count">
                  {countHeader}
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((item, index) => (
                <tr key={`${title}-${item.domain}-${index}`}>
                  <td className="query-cell-nowrap">#{index + 1}</td>
                  <td className="query-cell-domain">{item.domain}</td>
                  <td className="stats-cell-count">
                    {item.count.toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

interface TopClientPanelProps {
  title: string;
  countHeader: string;
  items: DNSTopClientItem[];
  emptyMessage: string;
}

/**
 * Reusable ranked table panel for top querying or blocked DNS clients.
 */
const TopClientPanel: React.FC<TopClientPanelProps> = ({
  title,
  countHeader,
  items,
  emptyMessage,
}) => {
  return (
    <div className="stats-panel">
      <h3 className="stats-panel__title">{title}</h3>
      {items.length === 0 ? (
        <div className="empty-state">
          <p className="muted">{emptyMessage}</p>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="query-table">
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Client</th>
                <th scope="col" className="stats-cell-count">
                  {countHeader}
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((item, index) => {
                const clientInfo = formatTopClient(item);
                return (
                  <tr key={`${title}-${item.ip}-${item.name ?? "anon"}-${index}`}>
                    <td className="query-cell-nowrap">#{index + 1}</td>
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
                    <td className="stats-cell-count">
                      {item.count.toLocaleString()}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

/**
 * DNS Dashboard Statistics section.
 *
 * Fetches summary query breakdown (`/dns/stats`), top domains (`/dns/top-domains`),
 * and top clients (`/dns/top-clients`) concurrently via `Promise.allSettled`.
 * Keeps each endpoint's state independent so partial Pi-hole failures never hide
 * successful panels or overwrite previously loaded statistics on failed refreshes.
 */
export const DnsStatisticsSection: React.FC = () => {
  const [statsData, setStatsData] = useState<DNSStatsResponse | null>(null);
  const [topDomainsData, setTopDomainsData] =
    useState<DNSTopDomainsResponse | null>(null);
  const [topClientsData, setTopClientsData] =
    useState<DNSTopClientsResponse | null>(null);

  const [statsError, setStatsError] = useState<string | null>(null);
  const [topDomainsError, setTopDomainsError] = useState<string | null>(null);
  const [topClientsError, setTopClientsError] = useState<string | null>(null);

  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);

  // Prevent stale responses from overlapping requests or post-unmount updates.
  const latestRequestIdRef = useRef<number>(0);
  const isMountedRef = useRef<boolean>(true);

  const loadStatistics = useCallback(async () => {
    const requestId = ++latestRequestIdRef.current;
    setLoading(true);

    const [statsResult, topDomainsResult, topClientsResult] =
      await Promise.allSettled([
        fetchDnsStats(),
        fetchTopDomains(DEFAULT_TOP_COUNT),
        fetchTopClients(DEFAULT_TOP_COUNT),
      ]);

    if (!isMountedRef.current || requestId !== latestRequestIdRef.current) {
      return;
    }

    // Update each endpoint slice independently; failed refreshes preserve prior data.
    if (statsResult.status === "fulfilled") {
      setStatsData(statsResult.value);
      setStatsError(null);
    } else {
      setStatsError(
        extractErrorMessage(
          statsResult.reason,
          "Failed to load DNS summary statistics."
        )
      );
    }

    if (topDomainsResult.status === "fulfilled") {
      setTopDomainsData(topDomainsResult.value);
      setTopDomainsError(null);
    } else {
      setTopDomainsError(
        extractErrorMessage(
          topDomainsResult.reason,
          "Failed to load top domains."
        )
      );
    }

    if (topClientsResult.status === "fulfilled") {
      setTopClientsData(topClientsResult.value);
      setTopClientsError(null);
    } else {
      setTopClientsError(
        extractErrorMessage(
          topClientsResult.reason,
          "Failed to load top DNS clients."
        )
      );
    }

    setHasLoadedOnce(true);
    setLoading(false);
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    loadStatistics();

    return () => {
      isMountedRef.current = false;
    };
  }, [loadStatistics]);

  const allEndpointsFailed = Boolean(
    statsError && topDomainsError && topClientsError
  );

  return (
    <section className="section" aria-busy={loading}>
      <div className="section-header">
        <div>
          <h2>DNS Activity Statistics</h2>
          <p className="muted section-subtitle">
            Query resolution breakdown, top queried domains, and most active LAN clients.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={loading}
          onClick={loadStatistics}
        >
          {loading && hasLoadedOnce ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {loading && !hasLoadedOnce && (
        <p className="muted">Loading DNS statistics...</p>
      )}

      {allEndpointsFailed && (
        <div className="alert-error" role="alert">
          Unable to load DNS statistics. Summary, top domains, and top clients requests failed ({statsError}).
        </div>
      )}

      {!allEndpointsFailed && statsError && (
        <div className="alert-error" role="alert">
          Summary statistics error: {statsError}
        </div>
      )}

      {statsData && (
        <div className="card-grid">
          <StatusCard
            title="Allowed Queries"
            value={statsData.allowed_queries.toLocaleString()}
            tone="ok"
            subtitle={`${statsData.forwarded_queries.toLocaleString()} forwarded · ${statsData.cached_queries.toLocaleString()} cached`}
          />
          <StatusCard
            title="Unique Domains"
            value={statsData.unique_domains.toLocaleString()}
            tone="neutral"
            subtitle={`${statsData.domains_being_blocked.toLocaleString()} on blocklists`}
          />
          <StatusCard
            title="Forwarded Queries"
            value={statsData.forwarded_queries.toLocaleString()}
            tone="neutral"
            subtitle={`Of ${statsData.total_queries.toLocaleString()} total queries`}
          />
          <StatusCard
            title="Cached Queries"
            value={statsData.cached_queries.toLocaleString()}
            tone="ok"
            subtitle={`Of ${statsData.total_queries.toLocaleString()} total queries`}
          />
        </div>
      )}

      {!allEndpointsFailed && topDomainsError && (
        <div className="alert-error stats-section-alert" role="alert">
          Top domains error: {topDomainsError}
        </div>
      )}

      {topDomainsData && (
        <div className="stats-panels-grid">
          <TopDomainPanel
            title="Top Permitted Domains"
            countHeader="Queries"
            items={topDomainsData.permitted}
            emptyMessage="No permitted domain activity recorded yet."
          />
          <TopDomainPanel
            title="Top Blocked Domains"
            countHeader="Blocked Queries"
            items={topDomainsData.blocked}
            emptyMessage="No blocked domain activity recorded yet."
          />
        </div>
      )}

      {!allEndpointsFailed && topClientsError && (
        <div className="alert-error stats-section-alert" role="alert">
          Top clients error: {topClientsError}
        </div>
      )}

      {topClientsData && (
        <div className="stats-panels-grid">
          <TopClientPanel
            title="Top Clients (Total Queries)"
            countHeader="Queries"
            items={topClientsData.total_clients}
            emptyMessage="No client query activity recorded yet."
          />
          <TopClientPanel
            title="Top Clients (Blocked Queries)"
            countHeader="Blocked Queries"
            items={topClientsData.blocked_clients}
            emptyMessage="No blocked client activity recorded yet."
          />
        </div>
      )}
    </section>
  );
};
