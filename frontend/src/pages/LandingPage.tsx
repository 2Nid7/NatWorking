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
import { useAuth } from "../context/AuthContext";
import type { DNSStatusResponse } from "../types/dns";
import type { HealthResponse } from "../types/health";

/**
 * Initial LANShield dashboard landing page.
 *
 * Queries `/api/v1/health` and `/api/v1/dns/status` from FastAPI to display
 * live PostgreSQL and Pi-hole connectivity along with DNS filtering controls.
 */

export const LandingPage: React.FC = () => {
  const { user, logout } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [dnsStatus, setDnsStatus] = useState<DNSStatusResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const busyRef = useRef<boolean>(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  // Incremented after successful quick Block/Allow actions to refresh domain rules.
  const [domainRuleRefreshKey, setDomainRuleRefreshKey] = useState<number>(0);

  const loadDashboard = useCallback(async () => {
    try {
      const [healthData, dnsData] = await Promise.allSettled([
        fetchHealthStatus(),
        fetchDnsStatus(),
      ]);

      if (healthData.status === "fulfilled") {
        setHealth(healthData.value);
        setError(null);
      } else {
        setError(
          healthData.reason instanceof Error
            ? healthData.reason.message
            : "Backend unreachable"
        );
      }

      if (dnsData.status === "fulfilled") {
        setDnsStatus(dnsData.value);
        setDnsError(null);
      } else {
        setDnsError(
          dnsData.reason instanceof Error
            ? dnsData.reason.message
            : "Pi-hole metrics unavailable"
        );
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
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
      setDnsError(err instanceof Error ? err.message : "Failed to toggle DNS filtering");
    } finally {
      busyRef.current = false;
      setBusy(false);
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
      setActionMessage(`Gravity sync complete: ${result.message}`);
      const updated = await fetchDnsStatus();
      setDnsStatus(updated);
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : "Gravity update failed");
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  const handleDomainRuleChanged = useCallback(() => {
    setDomainRuleRefreshKey((prev) => prev + 1);
  }, []);

  const dbTone = health?.database === "connected" ? "ok" : "warn";
  const piholeTone = health?.pihole_integration === "connected" ? "ok" : "warn";

  return (
    <main className="page-container">
      <header className="hero">
        <div className="hero-top">
          <span className="badge">Stage 2 — Authenticated Control Plane</span>
          <div className="user-bar">
            <span className="muted">Signed in as <strong>{user?.username}</strong></span>
            <button type="button" className="btn btn-secondary" onClick={logout}>
              Logout
            </button>
          </div>
        </div>
        <h1>LANShield</h1>
        <p>
          Centralized network-wide DNS filtering management system built with
          FastAPI, React, TypeScript, PostgreSQL, and Pi-hole.
        </p>
      </header>

      <section className="section">
        <h2>System Connectivity</h2>
        {loading && <p className="muted">Checking backend, database, and Pi-hole status...</p>}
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
        dnsStatus={dnsStatus}
        busy={busy}
        actionMessage={actionMessage}
        error={dnsError}
        onToggle={handleToggle}
        onRefreshGravity={handleRefreshGravity}
      />

      <DnsDomainRulesSection refreshTrigger={domainRuleRefreshKey} />

      <DnsFilterListsSection />

      <DnsStatisticsSection />

      <DnsQueryLogSection onDomainRuleChanged={handleDomainRuleChanged} />

      <section className="section">
        <h2>Upcoming Architecture Modules</h2>
        <ul className="module-list">
          <li>User Authentication &amp; Protected Admin Endpoints</li>
          <li>Blocklist &amp; Allowlist Management</li>
          <li>LAN Device Discovery (IPv4 &amp; IPv6) &amp; Device Policies</li>
          <li>DNS Activity Monitoring &amp; Dashboard Analytics</li>
          <li>OTT Compatibility Research (YouTube, Prime Video, JioHotstar, Smart TVs)</li>
        </ul>
      </section>
    </main>
  );
};
