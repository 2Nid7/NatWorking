/**
 * Base API client helper.
 *
 * Centralizes `fetch` configuration, base URL resolution from Vite env vars,
 * and consistent HTTP error handling for all frontend API service modules.
 */

// Read optional API base URL; empty string falls back to Vite's `/api` proxy
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

/**
 * Send a typed JSON HTTP request to the LANShield FastAPI backend.
 *
 * @param path - API path starting with `/api/...`
 * @param options - Optional standard Fetch RequestInit overrides
 * @returns Parsed JSON payload typed as `T`
 */
export async function apiRequest<T>(path: string, options?: RequestInit): Promise<T> {
  // Combine optional base URL with the endpoint path
  const url = `${API_BASE_URL}${path}`;

  // Perform the HTTP request with JSON content headers
  const response = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  // Throw a descriptive error if the server returned an error status
  if (!response.ok) {
    throw new Error(`API request failed with status ${response.status}`);
  }

  // Parse and return the JSON response body
  return (await response.json()) as T;
}
