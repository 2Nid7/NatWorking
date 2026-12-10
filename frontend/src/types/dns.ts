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
 * Detailed real-time DNS query counts returned by `GET /api/v1/dns/stats`.
 */
export interface DNSStatsResponse {
  total_queries: number;
  blocked_queries: number;
  allowed_queries: number;
  forwarded_queries: number;
  cached_queries: number;
  percent_blocked: number;
  unique_domains: number;
  domains_being_blocked: number;
  active_clients: number;
  blocking_enabled: boolean;
}

/**
 * Single top permitted or blocked domain entry returned by `GET /api/v1/dns/top-domains`.
 */
export interface DNSTopDomainItem {
  domain: string;
  count: number;
}

/**
 * Combined top permitted and blocked domain rankings from `GET /api/v1/dns/top-domains`.
 */
export interface DNSTopDomainsResponse {
  permitted: DNSTopDomainItem[];
  blocked: DNSTopDomainItem[];
  limit: number;
}

/**
 * Single top querying client entry returned by `GET /api/v1/dns/top-clients`.
 */
export interface DNSTopClientItem {
  ip: string;
  name: string | null;
  count: number;
}

/**
 * Combined top client rankings (total and blocked) from `GET /api/v1/dns/top-clients`.
 */
export interface DNSTopClientsResponse {
  total_clients: DNSTopClientItem[];
  blocked_clients: DNSTopClientItem[];
  limit: number;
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

/**
 * Domain list polarity accepted by `/api/v1/dns/domains/{ruleType}` endpoints.
 */
export type DomainRuleRouteType = "block" | "allow";

/**
 * Payload sent to add an exact domain rule via `POST /api/v1/dns/domains/{block|allow}`.
 */
export interface DomainRuleRequest {
  domain: string;
  comment?: string | null;
}

/**
 * Partial update payload for `PATCH /api/v1/dns/domains/{block|allow}/{domain}`.
 *
 * Only supplied fields are updated; omitted fields stay unchanged in Pi-hole.
 */
export interface DomainRuleUpdateRequest {
  enabled?: boolean;
  comment?: string | null;
}

/**
 * Exact allow or deny domain rule returned by FastAPI (`DomainRuleResponse`).
 */
export interface DomainRule {
  domain: string;
  rule_type: "allow" | "deny";
  kind: "exact" | "regex";
  comment: string | null;
  enabled: boolean;
}

/**
 * List wrapper returned by `GET /api/v1/dns/domains/{block|allow}`.
 */
export interface DomainRuleListResponse {
  rules: DomainRule[];
}

/**
 * Filter list polarity accepted by `/api/v1/dns/lists`.
 */
export type FilterListType = "allow" | "block";

/**
 * Filter list subscription returned by `GET/POST/PATCH /api/v1/dns/lists`.
 */
export interface FilterList {
  id: number | null;
  address: string;
  type: FilterListType;
  comment: string | null;
  groups: number[];
  enabled: boolean;
}

/**
 * List wrapper returned by `GET /api/v1/dns/lists`.
 */
export interface FilterListListResponse {
  lists: FilterList[];
}

/**
 * Payload sent to subscribe Pi-hole to a filter list via `POST /api/v1/dns/lists`.
 */
export interface FilterListRequest {
  address: string;
  type: FilterListType;
  comment?: string | null;
  groups?: number[];
  enabled?: boolean;
}

/**
 * Partial update payload for `PATCH /api/v1/dns/lists`.
 *
 * Identifies the subscription by `(address, type)` in JSON body and sends only
 * fields intended to change so omitted attributes stay intact in Pi-hole.
 */
export interface FilterListUpdateRequest {
  address: string;
  type: FilterListType;
  comment?: string | null;
  groups?: number[];
  enabled?: boolean;
}

/**
 * Payload sent in the JSON body of `DELETE /api/v1/dns/lists`.
 */
export interface FilterListDeleteRequest {
  address: string;
  type: FilterListType;
}
