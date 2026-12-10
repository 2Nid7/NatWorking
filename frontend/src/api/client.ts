/**
 * Base API client helper with JWT Bearer attachment and HttpOnly cookie support.
 *
 * Keeps the short-lived access token in module memory (never `localStorage`) and
 * sends credentials (`include`) so HttpOnly refresh cookies flow automatically.
 */

// Read optional API base URL; empty string falls back to Vite's `/api` proxy
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

// Store the short-lived JWT access token strictly in memory
let inMemoryAccessToken: string | null = null;

/**
 * Update or clear the in-memory JWT access token used for API requests.
 */
export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

/**
 * Read the current in-memory JWT access token.
 */
export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

/**
 * Error class carrying HTTP status and backend detail message.
 */
export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/**
 * Send a typed JSON HTTP request to the LANShield FastAPI backend.
 *
 * @param path - API path starting with `/api/...`
 * @param options - Optional standard Fetch RequestInit overrides
 * @returns Parsed JSON payload typed as `T`
 */
export async function apiRequest<T>(path: string, options?: RequestInit): Promise<T> {
  const url = `${API_BASE_URL}${path}`;

  // Attach Authorization header automatically whenever an access token is set
  const authHeaders: Record<string, string> = inMemoryAccessToken
    ? { Authorization: `Bearer ${inMemoryAccessToken}` }
    : {};

  const response = await fetch(url, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...authHeaders,
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  if (!response.ok) {
    let message = `API request failed with status ${response.status}`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (errBody?.detail) {
        message = errBody.detail;
      }
    } catch {
      // Fall back to generic status message when response body is not JSON
    }
    throw new ApiError(response.status, message);
  }

  // HTTP 204/205 responses have no body, so skip `.json()` parsing cleanly
  if (response.status === 204 || response.status === 205) {
    return undefined as T;
  }

  return (await response.json()) as T;
}
