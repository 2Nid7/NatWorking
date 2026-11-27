/**
 * TypeScript contracts matching the FastAPI DNS Filtering Management schemas.
 */

export interface DNSStatusResponse {
  enabled: boolean;
  status: "enabled" | "disabled";
  timer_seconds: number | null;
  total_queries: number;
  blocked_queries: number;
  percent_blocked: number;
  domains_being_blocked: number;
  active_clients: number;
}

export interface DNSToggleRequest {
  enabled: boolean;
  duration_seconds?: number | null;
}

export interface GravityRefreshResponse {
  status: "ok";
  message: string;
}
