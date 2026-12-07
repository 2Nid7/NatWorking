import { apiRequest } from "./client";
import type {
  DNSAttributedQueryListResponse,
  DNSQueryListResponse,
  DNSQueryParams,
  DNSStatusResponse,
  DNSToggleRequest,
  GravityRefreshResponse,
} from "../types/dns";

/**
 * Fetch live Pi-hole DNS filtering status and summary metrics via FastAPI.
 */
export async function fetchDnsStatus(): Promise<DNSStatusResponse> {
  return apiRequest<DNSStatusResponse>("/api/v1/dns/status");
}

/**
 * Fetch paginated recent DNS query logs with optional server-side filters.
 *
 * Trims optional string filters and omits blank values so invalid empty
 * parameters (such as an empty `client_ip`) are never sent to FastAPI.
 */
export async function fetchDnsQueries(
  params: DNSQueryParams & { include_attribution: true }
): Promise<DNSAttributedQueryListResponse>;
export async function fetchDnsQueries(
  params?: DNSQueryParams & { include_attribution?: false }
): Promise<DNSQueryListResponse>;
export async function fetchDnsQueries(
  params?: DNSQueryParams
): Promise<DNSQueryListResponse | DNSAttributedQueryListResponse>;
export async function fetchDnsQueries(
  params: DNSQueryParams = {}
): Promise<DNSQueryListResponse | DNSAttributedQueryListResponse> {
  const searchParams = new URLSearchParams();

  // Serialize finite numeric parameters (`0` is valid for offset and cursor).
  if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
    searchParams.set("limit", String(params.limit));
  }
  if (typeof params.offset === "number" && Number.isFinite(params.offset)) {
    searchParams.set("offset", String(params.offset));
  }
  if (typeof params.cursor === "number" && Number.isFinite(params.cursor)) {
    searchParams.set("cursor", String(params.cursor));
  }

  // Trim optional string filters and omit blank/whitespace-only entries.
  const optionalStrings: Array<
    [keyof Pick<DNSQueryParams, "domain" | "status" | "client_ip" | "from_ts" | "until_ts">, string | undefined]
  > = [
    ["domain", params.domain],
    ["status", params.status],
    ["client_ip", params.client_ip],
    ["from_ts", params.from_ts],
    ["until_ts", params.until_ts],
  ];
  for (const [key, rawValue] of optionalStrings) {
    if (typeof rawValue === "string") {
      const trimmed = rawValue.trim();
      if (trimmed.length > 0) {
        searchParams.set(key, trimmed);
      }
    }
  }

  // Serialize explicit boolean flag when provided by caller.
  if (typeof params.include_attribution === "boolean") {
    searchParams.set("include_attribution", String(params.include_attribution));
  }

  const queryString = searchParams.toString();
  const path = queryString ? `/api/v1/dns/queries?${queryString}` : "/api/v1/dns/queries";
  return apiRequest<DNSQueryListResponse | DNSAttributedQueryListResponse>(path);
}

/**
 * Enable, disable, or temporarily pause DNS filtering via FastAPI.
 */
export async function toggleDnsBlocking(
  payload: DNSToggleRequest
): Promise<DNSStatusResponse> {
  return apiRequest<DNSStatusResponse>("/api/v1/dns/toggle", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

/**
 * Trigger a Pi-hole Gravity blocklist rebuild via FastAPI.
 */
export async function refreshGravity(): Promise<GravityRefreshResponse> {
  return apiRequest<GravityRefreshResponse>("/api/v1/dns/gravity/refresh", {
    method: "POST",
  });
}
