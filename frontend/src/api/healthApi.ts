import { apiRequest } from "./client";
import type { HealthResponse } from "../types/health";

/**
 * Fetch live backend and PostgreSQL health status from `/api/v1/health`.
 */
export async function fetchHealthStatus(): Promise<HealthResponse> {
  // Delegate the HTTP GET call to the shared API client
  return apiRequest<HealthResponse>("/api/v1/health");
}
