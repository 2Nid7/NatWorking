import React from "react";
import type { DNSStatusResponse } from "../types/dns";

interface DnsControlPanelProps {
  dnsStatus: DNSStatusResponse | null;
  busy: boolean;
  actionMessage: string | null;
  error: string | null;
  onToggle: (enabled: boolean, durationSeconds?: number) => void;
  onRefreshGravity: () => void;
}

/**
 * Interactive DNS Filtering Management panel.
 *
 * Displays live query/blocking metrics from Pi-hole (proxied through FastAPI)
 * and provides controls to enable, pause for 5 minutes, disable, or update Gravity.
 */
export const DnsControlPanel: React.FC<DnsControlPanelProps> = ({
  dnsStatus,
  busy,
  actionMessage,
  error,
  onToggle,
  onRefreshGravity,
}) => {
  return (
    <section className="section">
      <h2>DNS Filtering Control</h2>
      {error && (
        <div className="alert-error" role="alert">
          DNS service error: {error}
        </div>
      )}
      {actionMessage && (
        <div className="alert-info" role="status">
          {actionMessage}
        </div>
      )}

      {dnsStatus ? (
        <div className="dns-panel">
          <div className="card-grid">
            <div className={`status-card ${dnsStatus.enabled ? "status-card--ok" : "status-card--warn"}`}>
              <span className="status-card__title">Blocking Status</span>
              <strong className="status-card__value">
                {dnsStatus.enabled ? "Active" : "Paused / Disabled"}
              </strong>
              <span className="status-card__subtitle">
                {dnsStatus.timer_seconds
                  ? `Resumes in ${dnsStatus.timer_seconds}s`
                  : "Network-wide DNS filtering"}
              </span>
            </div>

            <div className="status-card">
              <span className="status-card__title">Domains on Blocklists</span>
              <strong className="status-card__value">
                {dnsStatus.domains_being_blocked.toLocaleString()}
              </strong>
              <span className="status-card__subtitle">Compiled in Pi-hole Gravity</span>
            </div>

            <div className="status-card">
              <span className="status-card__title">Queries Blocked</span>
              <strong className="status-card__value">
                {dnsStatus.blocked_queries.toLocaleString()} / {dnsStatus.total_queries.toLocaleString()}
              </strong>
              <span className="status-card__subtitle">
                {dnsStatus.percent_blocked.toFixed(1)}% block rate ({dnsStatus.active_clients} active clients)
              </span>
            </div>
          </div>

          <div className="button-row">
            {dnsStatus.enabled ? (
              <>
                <button
                  type="button"
                  className="btn btn-warn"
                  disabled={busy}
                  onClick={() => onToggle(false, 300)}
                >
                  Pause 5 Min
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={busy}
                  onClick={() => onToggle(false)}
                >
                  Disable Filtering
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => onToggle(true)}
              >
                Enable Filtering
              </button>
            )}

            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={onRefreshGravity}
            >
              {busy ? "Working..." : "Update Gravity"}
            </button>
          </div>
        </div>
      ) : (
        <p className="muted">Loading live Pi-hole metrics...</p>
      )}
    </section>
  );
};
