import { apiRequest } from "./client";
import type {
  DNSAttributedQueryListResponse,
  DNSQueryListResponse,
  DNSQueryParams,
  DNSStatsResponse,
  DNSStatusResponse,
  DNSToggleRequest,
  DNSTopClientsResponse,
  DNSTopDomainsResponse,
  DomainRule,
  DomainRuleListResponse,
  DomainRuleRequest,
  DomainRuleRouteType,
  DomainRuleUpdateRequest,
  FilterList,
  FilterListDeleteRequest,
  FilterListListResponse,
  FilterListRequest,
  FilterListType,
  FilterListUpdateRequest,
  GravityRefreshResponse,
} from "../types/dns";

/**
 * Fetch live Pi-hole DNS filtering status and summary metrics via FastAPI.
 */
export async function fetchDnsStatus(): Promise<DNSStatusResponse> {
  return apiRequest<DNSStatusResponse>("/api/v1/dns/status");
}

/**
 * Fetch detailed real-time DNS query breakdown statistics via FastAPI.
 */
export async function fetchDnsStats(): Promise<DNSStatsResponse> {
  return apiRequest<DNSStatsResponse>("/api/v1/dns/stats");
}

/**
 * Fetch top permitted and blocked queried domains from Pi-hole via FastAPI.
 */
export async function fetchTopDomains(
  count: number = 10
): Promise<DNSTopDomainsResponse> {
  const searchParams = new URLSearchParams({ count: String(count) });
  return apiRequest<DNSTopDomainsResponse>(
    `/api/v1/dns/top-domains?${searchParams.toString()}`
  );
}

/**
 * Fetch top DNS clients ranked by total and blocked queries via FastAPI.
 */
export async function fetchTopClients(
  count: number = 10
): Promise<DNSTopClientsResponse> {
  const searchParams = new URLSearchParams({ count: String(count) });
  return apiRequest<DNSTopClientsResponse>(
    `/api/v1/dns/top-clients?${searchParams.toString()}`
  );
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

/**
 * Fetch exact domain rules configured in Pi-hole's blocklist or allowlist.
 */
export async function fetchDomainRules(
  ruleType: DomainRuleRouteType
): Promise<DomainRuleListResponse> {
  return apiRequest<DomainRuleListResponse>(`/api/v1/dns/domains/${ruleType}`);
}

/**
 * Add an exact domain rule to Pi-hole's blocklist or allowlist.
 */
export async function addDomainRule(
  ruleType: DomainRuleRouteType,
  request: DomainRuleRequest
): Promise<DomainRule> {
  const trimmedComment =
    typeof request.comment === "string" ? request.comment.trim() : "";
  const payload: DomainRuleRequest = {
    domain: request.domain.trim(),
    ...(trimmedComment.length > 0 ? { comment: trimmedComment } : {}),
  };

  return apiRequest<DomainRule>(`/api/v1/dns/domains/${ruleType}`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

/**
 * Remove an exact domain rule from Pi-hole's blocklist or allowlist.
 */
export async function removeDomainRule(
  ruleType: DomainRuleRouteType,
  domain: string
): Promise<void> {
  const encodedDomain = encodeURIComponent(domain.trim());
  await apiRequest<void>(`/api/v1/dns/domains/${ruleType}/${encodedDomain}`, {
    method: "DELETE",
  });
}

/**
 * Update an existing exact domain rule's enabled flag and/or comment.
 *
 * Includes only fields present in `request` so FastAPI and Pi-hole preserve
 * omitted attributes.
 */
export async function updateDomainRule(
  ruleType: DomainRuleRouteType,
  domain: string,
  request: DomainRuleUpdateRequest
): Promise<DomainRule> {
  const payload: DomainRuleUpdateRequest = {};
  if (typeof request.enabled === "boolean") {
    payload.enabled = request.enabled;
  }
  if ("comment" in request && request.comment !== undefined) {
    if (request.comment === null) {
      payload.comment = null;
    } else {
      const trimmedComment = request.comment.trim();
      payload.comment = trimmedComment.length > 0 ? trimmedComment : null;
    }
  }

  const encodedDomain = encodeURIComponent(domain.trim());
  return apiRequest<DomainRule>(
    `/api/v1/dns/domains/${ruleType}/${encodedDomain}`,
    {
      method: "PATCH",
      body: JSON.stringify(payload),
    }
  );
}

/**
 * Fetch Pi-hole blocklist and/or allowlist URL subscriptions.
 */
export async function fetchFilterLists(
  listType?: FilterListType
): Promise<FilterListListResponse> {
  if (listType) {
    const searchParams = new URLSearchParams({ type: listType });
    return apiRequest<FilterListListResponse>(
      `/api/v1/dns/lists?${searchParams.toString()}`
    );
  }
  return apiRequest<FilterListListResponse>("/api/v1/dns/lists");
}

/**
 * Add a Pi-hole blocklist or allowlist URL subscription.
 */
export async function addFilterList(
  request: FilterListRequest
): Promise<FilterList> {
  const trimmedComment =
    typeof request.comment === "string" ? request.comment.trim() : "";
  const payload: FilterListRequest = {
    address: request.address.trim(),
    type: request.type,
    ...(trimmedComment.length > 0 ? { comment: trimmedComment } : {}),
    ...(Array.isArray(request.groups) ? { groups: request.groups } : {}),
    ...(typeof request.enabled === "boolean"
      ? { enabled: request.enabled }
      : {}),
  };

  return apiRequest<FilterList>("/api/v1/dns/lists", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

/**
 * Update an existing filter list subscription via JSON body `(address, type)`.
 *
 * Includes only fields present in `request` so FastAPI and Pi-hole preserve
 * omitted fields.
 */
export async function updateFilterList(
  request: FilterListUpdateRequest
): Promise<FilterList> {
  const payload: FilterListUpdateRequest = {
    address: request.address.trim(),
    type: request.type,
  };

  if (typeof request.enabled === "boolean") {
    payload.enabled = request.enabled;
  }
  if ("comment" in request && request.comment !== undefined) {
    if (request.comment === null) {
      payload.comment = null;
    } else {
      const trimmedComment = request.comment.trim();
      payload.comment = trimmedComment.length > 0 ? trimmedComment : null;
    }
  }
  if (Array.isArray(request.groups)) {
    payload.groups = request.groups;
  }

  return apiRequest<FilterList>("/api/v1/dns/lists", {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

/**
 * Remove a filter list subscription via JSON body on `DELETE /api/v1/dns/lists`.
 */
export async function removeFilterList(
  request: FilterListDeleteRequest
): Promise<void> {
  const payload: FilterListDeleteRequest = {
    address: request.address.trim(),
    type: request.type,
  };

  await apiRequest<void>("/api/v1/dns/lists", {
    method: "DELETE",
    body: JSON.stringify(payload),
  });
}
