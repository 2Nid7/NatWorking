import { apiRequest } from "./client";
import type {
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
