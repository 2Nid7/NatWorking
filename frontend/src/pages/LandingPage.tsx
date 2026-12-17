import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchDnsStatus,
  refreshGravity,
  toggleDnsBlocking,
} from "../api/dnsApi";
import { fetchHealthStatus } from "../api/healthApi";
import { DnsControlPanel } from "../components/DnsControlPanel";
import { DnsDomainRulesSection } from "../components/DnsDomainRulesSection";
import { DnsFilterListsSection } from "../components/DnsFilterListsSection";
import { DnsQueryLogSection } from "../components/DnsQueryLogSection";
import { DnsStatisticsSection } from "../components/DnsStatisticsSection";
import { StatusCard } from "../components/StatusCard";
import type { DNSStatusResponse } from "../types/dns";
import type { HealthResponse } from "../types/health";
import { extractErrorMessage } from "../utils/errors";

/**
 * Main LANShield dashboard page rendered inside `AppShell` (`/`).
 *
 * Queries `/api/v1/health` and `/api/v1/dns/status` concurrently on mount and
 * via the System Connectivity `Refresh` action while keeping statistics, query
 * logs, domain rules, and filter-list subscriptions independently self-contained.
 */
export const LandingPage: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [dnsStatus, setDnsStatus] = useState<DNSStatusResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  // Incremented after successful quick Block/Allow actions to refresh domain rules.
  const [domainRuleRefreshKey, setDomainRuleRefreshKey] = useState<number>(0);

  const busyRef = useRef<boolean>(false);
  // Guard against stale async connectivity responses or state updates after unmount.
  const latestDashboardRequestIdRef = useRef<number>(0);
  const isMountedRef = useRef<boolean>(true);

  const loadDashboard = useCallback(async () => {
    const requestId = ++latestDashboardRequestIdRef.current;
    setLoading(true);

    try {
      const [healthData, dnsData] = await Promise.allSettled([
        fetchHealthStatus(),
        fetchDnsStatus(),
      ]);

      if (
        !isMountedRef.current ||
        requestId !== latestDashboardRequestIdRef.current
      ) {
        return;
      }

      if (healthData.status === "fulfilled") {
        setHealth(healthData.value);
        setError(null);
      } else {
        setError(
          extractErrorMessage(healthData.reason, "Backend unreachable")
        );
      }

      if (dnsData.status === "fulfilled") {
        setDnsStatus(dnsData.value);
        setDnsError(null);
      } else {
        setDnsError(
          extractErrorMessage(dnsData.reason, "Pi-hole metrics unavailable")
        );
      }
    } finally {
      if (
        isMountedRef.current &&
        requestId === latestDashboardRequestIdRef.current
      ) {
        setHasLoadedOnce(true);
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    loadDashboard();

    return () => {
      isMountedRef.current = false;
    };
  }, [loadDashboard]);

  async function handleToggle(enabled: boolean, durationSeconds?: number) {
    if (busyRef.current) {
      return;
    }
    busyRef.current = true;
    setBusy(true);
    setActionMessage(null);
    setDnsError(null);
    try {
      const updated = await toggleDnsBlocking({
        enabled,
        duration_seconds: durationSeconds ?? null,
      });
      if (!isMountedRef.current) {
        return;
      }
      setDnsStatus(updated);
      setActionMessage(
        enabled
          ? "DNS filtering enabled."
          : durationSeconds
            ? durationSeconds === 3600
              ? "DNS filtering paused for 1 hour."
              : `DNS filtering paused for ${Math.round(durationSeconds / 60)} minutes.`
            : "DNS filtering disabled."
      );
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setDnsError(
        extractErrorMessage(err, "Failed to toggle DNS filtering")
      );
    } finally {
      busyRef.current = false;
      if (isMountedRef.current) {
        setBusy(false);
      }
    }
  }

  async function handleRefreshGravity() {
    if (busyRef.current) {
      return;
    }
    busyRef.current = true;
    setBusy(true);
    setActionMessage(null);
    setDnsError(null);
    try {
      const result = await refreshGravity();
      if (!isMountedRef.current) {
        return;
      }
      setActionMessage(`Gravity sync complete: ${result.message}`);
      const updated = await fetchDnsStatus();
      if (!isMountedRef.current) {
        return;
      }
      setDnsStatus(updated);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setDnsError(extractErrorMessage(err, "Gravity update failed"));
    } finally {
      busyRef.current = false;
      if (isMountedRef.current) {
        setBusy(false);
      }
    }
  }

  const handleDomainRuleChanged = useCallback(() => {
    setDomainRuleRefreshKey((prev) => prev + 1);
  }, []);

  const dbTone = health?.database === "connected" ? "ok" : "warn";
  const piholeTone = health?.pihole_integration === "connected" ? "ok" : "warn";

  return (
    <>
      <section className="hero">
        <h1>LANShield</h1>
        <p>
          Monitor and manage network-wide DNS filtering, blocking rules,
          subscription lists, and live query activity.
        </p>
      </section>

      <section
        className="section"
        aria-labelledby="system-connectivity-heading"
        aria-busy={loading}
      >
        <div className="section-header">
          <div>
            <h2 id="system-connectivity-heading">System Connectivity</h2>
            <p className="muted section-subtitle">
              Live FastAPI backend, PostgreSQL database, and Pi-hole engine reachability.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={loading}
            onClick={loadDashboard}
          >
            {loading && hasLoadedOnce ? "Refreshing..." : "Refresh"}
          </button>
        </div>

        {loading && !hasLoadedOnce && (
          <p className="muted">Checking backend, database, and Pi-hole status...</p>
        )}
        {error && (
          <div className="alert-error" role="alert">
            Backend connection failed: {error}
          </div>
        )}

        <div className="card-grid">
          <StatusCard
            title="FastAPI Backend"
            value={error ? "Offline" : health ? health.status.toUpperCase() : "Checking..."}
            tone={error ? "warn" : health?.status === "ok" ? "ok" : "neutral"}
            subtitle={health ? `Env: ${health.environment}` : undefined}
          />
          <StatusCard
            title="PostgreSQL Database"
            value={health ? health.database : error ? "Unknown" : "Checking..."}
            tone={health ? dbTone : "neutral"}
            subtitle="Verified via SELECT 1"
          />
          <StatusCard
            title="Pi-hole DNS Engine"
            value={health ? health.pihole_integration : error ? "Unknown" : "Checking..."}
            tone={health ? piholeTone : "neutral"}
            subtitle="Verified via Pi-hole v6 REST API"
          />
        </div>
      </section>

      <DnsControlPanel
        loading={loading}
        dnsStatus={dnsStatus}
        busy={busy}
        actionMessage={actionMessage}
        error={dnsError}
        onToggle={handleToggle}
        onRefreshGravity={handleRefreshGravity}
      />

      <DnsStatisticsSection />

      <DnsQueryLogSection onDomainRuleChanged={handleDomainRuleChanged} />

      <DnsDomainRulesSection refreshTrigger={domainRuleRefreshKey} />

      <DnsFilterListsSection />
    </>
  );
};
