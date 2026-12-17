import React, { useEffect, useState } from "react";
import type { DNSStatusResponse } from "../types/dns";

export interface PauseDurationOption {
  seconds: 300 | 900 | 3600;
  label: string;
  buttonLabel: string;
}

export const PAUSE_DURATION_OPTIONS: ReadonlyArray<PauseDurationOption> = [
  { seconds: 300, label: "5 minutes (300s)", buttonLabel: "Pause 5 Min" },
  { seconds: 900, label: "15 minutes (900s)", buttonLabel: "Pause 15 Min" },
  { seconds: 3600, label: "1 hour (3600s)", buttonLabel: "Pause 1 Hour" },
];

interface DnsControlPanelProps {
  dnsStatus: DNSStatusResponse | null;
  loading?: boolean;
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
 * and provides controls to enable, pause for 5/15/60 minutes, confirm indefinite
 * disabling, or trigger a manual Gravity update.
 */
export const DnsControlPanel: React.FC<DnsControlPanelProps> = ({
  dnsStatus,
  loading = false,
  busy,
  actionMessage,
  error,
  onToggle,
  onRefreshGravity,
}) => {
  const [selectedPauseSeconds, setSelectedPauseSeconds] = useState<
    300 | 900 | 3600
  >(300);
  const [confirmingDisable, setConfirmingDisable] = useState<boolean>(false);

  // Close the indefinite-disable confirmation automatically once filtering turns off.
  useEffect(() => {
    if (!dnsStatus?.enabled) {
      setConfirmingDisable(false);
    }
  }, [dnsStatus?.enabled]);

  const selectedOption =
    PAUSE_DURATION_OPTIONS.find(
      (option) => option.seconds === selectedPauseSeconds
    ) ?? PAUSE_DURATION_OPTIONS[0];

  function handlePauseClick() {
    if (busy) {
      return;
    }
    setConfirmingDisable(false);
    onToggle(false, selectedPauseSeconds);
  }

  function handleConfirmIndefiniteDisable() {
    if (busy) {
      return;
    }
    onToggle(false);
  }

  function handleEnableClick() {
    if (busy) {
      return;
    }
    onToggle(true);
  }

  return (
    <section className="section" aria-busy={loading || busy}>
      <div className="section-header">
        <div>
          <h2>DNS Filtering Control</h2>
          <p className="muted section-subtitle">
            Monitor Pi-hole blocking status, schedule temporary pauses, or trigger a manual Gravity update.
          </p>
        </div>
      </div>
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

          <div className="button-row dns-control-actions">
            {dnsStatus.enabled ? (
              <>
                <div className="pause-control-group">
                  <label className="pause-duration-label">
                    <span className="muted">Pause duration</span>
                    <select
                      aria-label="Pause duration"
                      value={selectedPauseSeconds}
                      disabled={busy}
                      onChange={(e) =>
                        setSelectedPauseSeconds(
                          Number(e.target.value) as 300 | 900 | 3600
                        )
                      }
                    >
                      {PAUSE_DURATION_OPTIONS.map((option) => (
                        <option key={option.seconds} value={option.seconds}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button
                    type="button"
                    className="btn btn-warn"
                    disabled={busy}
                    onClick={handlePauseClick}
                  >
                    {selectedOption.buttonLabel}
                  </button>
                </div>

                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={busy || confirmingDisable}
                  onClick={() => setConfirmingDisable(true)}
                >
                  Disable Filtering
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={handleEnableClick}
              >
                Enable Filtering
              </button>
            )}

            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={() => {
                if (!busy) {
                  onRefreshGravity();
                }
              }}
            >
              {busy ? "Working..." : "Update Gravity"}
            </button>
          </div>

          {dnsStatus.enabled && confirmingDisable && (
            <div
              className="confirm-banner"
              role="region"
              aria-label="Confirm indefinite disable"
            >
              <p className="confirm-banner__text">
                Disable DNS filtering indefinitely? Network-wide ad and tracker
                blocking will remain disabled until you manually enable it again.
              </p>
              <div className="button-row">
                <button
                  type="button"
                  className="btn btn-warn"
                  disabled={busy}
                  onClick={handleConfirmIndefiniteDisable}
                >
                  {busy ? "Disabling..." : "Confirm Disable"}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={busy}
                  onClick={() => setConfirmingDisable(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      ) : loading ? (
        <p className="muted">Loading live Pi-hole metrics...</p>
      ) : (
        <div className="empty-state">
          <p className="muted">
            Live Pi-hole status is currently unavailable. Use Refresh to retry.
          </p>
        </div>
      )}
    </section>
  );
};
