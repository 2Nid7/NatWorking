/**
 * TypeScript contract matching the FastAPI `HealthResponse` Pydantic model.
 */
export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  environment: string;
  database: string;
  pihole_integration: string;
  timestamp: string;
}
