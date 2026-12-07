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

/**
 * Attribution outcome reported by `DeviceActivityService` when device attribution is enabled.
 */
export type AttributionStatus =
  | "attributed"
  | "unregistered"
  | "ambiguous"
  | "infrastructure_shared";

/**
 * Compact device summary attached to an attributed DNS query record.
 */
export interface AttributedDeviceSummary {
  id: string;
  name: string;
  hostname: string | null;
  device_type: string;
  status: string;
}

/**
 * Raw DNS query log record returned by `GET /api/v1/dns/queries`.
 */
export interface DNSQueryEntry {
  query_id: number | null;
  timestamp: string | null;
  domain: string;
  query_type: string;
  status: string;
  client_ip: string | null;
  client_name: string | null;
  reply_type: string | null;
}

/**
 * Enriched DNS query log record returned when `include_attribution=true`.
 */
export interface AttributedDNSQuery extends DNSQueryEntry {
  attribution_status: AttributionStatus;
  attribution_reason: string;
  matched_ip: string | null;
  device: AttributedDeviceSummary | null;
  candidate_device_ids: string[];
}

/**
 * Query parameters supported by `GET /api/v1/dns/queries`.
 */
export interface DNSQueryParams {
  limit?: number;
  offset?: number;
  domain?: string;
  status?: string;
  client_ip?: string;
  from_ts?: string;
  until_ts?: string;
  cursor?: number;
  include_attribution?: boolean;
}

/**
 * Paginated DNS query log response returned by `GET /api/v1/dns/queries`.
 */
export interface DNSQueryListResponse<TQuery extends DNSQueryEntry = DNSQueryEntry> {
  queries: TQuery[];
  total_records: number;
  filtered_records: number;
  limit: number;
  offset: number;
  cursor: number | null;
  earliest_timestamp: string | null;
}

/**
 * Paginated attributed DNS query log response (`include_attribution=true`).
 */
export type DNSAttributedQueryListResponse = DNSQueryListResponse<AttributedDNSQuery>;
