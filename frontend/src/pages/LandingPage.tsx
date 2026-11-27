import React, { useEffect, useState } from "react";
import { fetchHealthStatus } from "../api/healthApi";
import { StatusCard } from "../components/StatusCard";
import type { HealthResponse } from "../types/health";

/**
 * Initial landing page for LANShield.
 *
 * Queries the FastAPI `/api/v1/health` endpoint on mount to verify live
 * backend and PostgreSQL connectivity, and outlines planned modules.
 */
export const LandingPage: React.FC = () => {
  // Store the latest health payload returned by FastAPI
  const [health, setHealth] = useState<HealthResponse | null>(null);
  // Track loading state while waiting for the API response
  const [loading, setLoading] = useState<boolean>(true);
  // Capture any connection error if the backend is unreachable
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let isMounted = true;

    async function loadHealth() {
      try {
        // Call FastAPI health endpoint via typed API service
        const data = await fetchHealthStatus();
        if (isMounted) {
          setHealth(data);
          setError(null);
        }
      } catch (err) {
        if (isMounted) {
          setError(err instanceof Error ? err.message : "Backend unreachable");
        }
      } finally {
        if (isMounted) {
          setLoading(false);
        }
      }
    }

    loadHealth();

    // Prevent state updates if the user navigates away before fetch completes
    return () => {
      isMounted = false;
    };
  }, []);

  // Derive visual tone for the database card based on live response
  const dbTone = health?.database === "connected" ? "ok" : "warn";

  return (
    <main className="page-container">
      <header className="hero">
        <span className="badge">Phase 1 — Foundation</span>
        <h1>LANShield</h1>
        <p>
          Centralized network-wide DNS filtering management system built with
          FastAPI, React, TypeScript, PostgreSQL, and Pi-hole.
        </p>
      </header>

      <section className="section">
        <h2>System Connectivity</h2>
        {loading && <p className="muted">Checking backend and database status...</p>}
        {error && (
          <div className="alert-error" role="alert">
            Backend connection failed: {error}
          </div>
        )}

        <div className="card-grid">
          <StatusCard
            title="FastAPI Backend"
            value={error ? "Offline" : health ? health.status.toUpperCase() : "Checking..."}
            tone={error ? "warn" : health ? "ok" : "neutral"}
            subtitle={health ? `Env: ${health.environment}` : undefined}
          />
          <StatusCard
            title="PostgreSQL Database"
            value={health ? health.database : error ? "Unknown" : "Checking..."}
            tone={health ? dbTone : "neutral"}
            subtitle="Verified via SELECT 1"
          />
          <StatusCard
            title="Pi-hole Integration"
            value={health ? health.pihole_integration : "Prepared"}
            tone="neutral"
            subtitle="Scheduled for Phase 3"
          />
        </div>
      </section>

      <section className="section">
        <h2>Planned Architecture Modules</h2>
        <ul className="module-list">
          <li>User Authentication &amp; Protected Admin Endpoints</li>
          <li>DNS Filtering &amp; Blocklist / Allowlist Management</li>
          <li>LAN Device Discovery (IPv4 &amp; IPv6) &amp; Device Policies</li>
          <li>DNS Activity Monitoring &amp; Dashboard Analytics</li>
          <li>OTT Compatibility Research (YouTube, Prime Video, JioHotstar, Smart TVs)</li>
        </ul>
      </section>
    </main>
  );
};
