/**
 * Base API client helper with JWT Bearer attachment and HttpOnly cookie support.
 *
 * Keeps the short-lived access token in module memory (never `localStorage`) and
 * sends credentials (`include`) so HttpOnly refresh cookies flow automatically.
 */

// Read optional API base URL; empty string falls back to Vite's `/api` proxy
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

// Endpoints that must never trigger automatic token refresh or retry on 401.
const AUTH_RETRY_EXCLUDED_PATHS = new Set([
  "/api/v1/auth/login",
  "/api/v1/auth/refresh",
  "/api/v1/auth/logout",
]);

// Store the short-lived JWT access token strictly in memory.
let inMemoryAccessToken: string | null = null;
// Monotonically incremented on explicit login/logout/token-reset transitions so an
// in-flight refresh started under an older session cannot overwrite a newer state.
let authEpoch = 0;
// Shared single-flight refresh promise deduplicating concurrent 401 refresh calls.
let inFlightRefreshPromise: Promise<string> | null = null;
// Registered by AuthContext to transition React UI state when refresh fails.
let onSessionExpiredCallback: (() => void) | null = null;

/**
 * Update or clear the in-memory JWT access token used for API requests.
 * Advances the authentication generation so stale in-flight refreshes are discarded.
 */
export function setAccessToken(token: string | null): void {
  authEpoch += 1;
  inMemoryAccessToken = token;
  inFlightRefreshPromise = null;
}

/**
 * Read the current in-memory JWT access token.
 */
export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

/**
 * Register a callback invoked when an automatic token refresh fails during an
 * active session, allowing UI state to transition back to unauthenticated.
 */
export function setOnSessionExpired(callback: (() => void) | null): void {
  onSessionExpiredCallback = callback;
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

function normalizePathWithoutQuery(path: string): string {
  const queryStart = path.indexOf("?");
  return queryStart === -1 ? path : path.slice(0, queryStart);
}

function isReplayableBody(body: BodyInit | null | undefined): boolean {
  if (
    typeof ReadableStream !== "undefined" &&
    body instanceof ReadableStream
  ) {
    return false;
  }
  return true;
}

interface NormalizedCallerHeaders {
  headers: Record<string, string>;
  hasCustomContentType: boolean;
}

function normalizeCallerHeaders(
  headers?: HeadersInit
): NormalizedCallerHeaders {
  const out: Record<string, string> = {};
  let hasCustomContentType = false;

  const setHeader = (rawKey: string, value: string) => {
    const lowerKey = rawKey.toLowerCase();
    // Strip any caller-supplied Authorization header regardless of casing so
    // the active in-memory Bearer token never collides with stale headers.
    if (lowerKey === "authorization") {
      return;
    }
    if (lowerKey === "content-type") {
      hasCustomContentType = true;
    }
    out[rawKey] = value;
  };

  if (headers) {
    if (headers instanceof Headers) {
      headers.forEach((value, key) => setHeader(key, value));
    } else if (Array.isArray(headers)) {
      for (const [key, value] of headers) {
        setHeader(key, value);
      }
    } else {
      for (const [key, value] of Object.entries(headers)) {
        if (value !== undefined) {
          setHeader(key, value);
        }
      }
    }
  }

  return { headers: out, hasCustomContentType };
}

async function parseErrorMessage(response: Response): Promise<string> {
  let message = `API request failed with status ${response.status}`;
  try {
    const errBody = (await response.json()) as {
      detail?: string | Array<{ msg?: string }>;
    };
    if (typeof errBody?.detail === "string" && errBody.detail) {
      message = errBody.detail;
    } else if (Array.isArray(errBody?.detail) && errBody.detail.length > 0) {
      const messages = errBody.detail
        .map((item) => (typeof item?.msg === "string" ? item.msg : ""))
        .filter(Boolean);
      if (messages.length > 0) {
        message = messages.join("; ");
      }
    }
  } catch {
    // Fall back to generic status message when response body is not JSON
  }
  return message;
}

async function executeFetch(
  path: string,
  options: RequestInit | undefined,
  token: string | null
): Promise<Response> {
  const url = `${API_BASE_URL}${path}`;
  const { headers: callerHeaders, hasCustomContentType } =
    normalizeCallerHeaders(options?.headers);
  const isFormData =
    typeof FormData !== "undefined" && options?.body instanceof FormData;
  const defaultContentTypeHeaders: Record<string, string> =
    !isFormData && !hasCustomContentType
      ? { "Content-Type": "application/json" }
      : {};
  const authHeaders: Record<string, string> = token
    ? { Authorization: `Bearer ${token}` }
    : {};

  return fetch(url, {
    credentials: "include",
    ...options,
    headers: {
      ...defaultContentTypeHeaders,
      ...callerHeaders,
      ...authHeaders,
    },
  });
}

async function refreshAccessTokenSingleFlight(
  expectedEpoch: number
): Promise<string> {
  if (inFlightRefreshPromise) {
    return inFlightRefreshPromise;
  }

  const refreshTask = (async () => {
    const response = await fetch(`${API_BASE_URL}/api/v1/auth/refresh`, {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
      },
    });

    if (!response.ok) {
      const detail = await parseErrorMessage(response);
      // Only wipe current state and notify AuthContext if no newer login/logout occurred.
      if (authEpoch === expectedEpoch) {
        setAccessToken(null);
        onSessionExpiredCallback?.();
      }
      throw new ApiError(response.status, detail);
    }

    const tokenPayload = (await response.json()) as { access_token?: string };
    if (!tokenPayload?.access_token) {
      if (authEpoch === expectedEpoch) {
        setAccessToken(null);
        onSessionExpiredCallback?.();
      }
      throw new ApiError(401, "Invalid token refresh response.");
    }

    // Discard stale refresh tokens if logout or a newer login replaced the session mid-flight.
    if (authEpoch !== expectedEpoch) {
      throw new ApiError(401, "Authentication session changed during token refresh.");
    }

    inMemoryAccessToken = tokenPayload.access_token;
    return tokenPayload.access_token;
  })().finally(() => {
    if (inFlightRefreshPromise === refreshTask) {
      inFlightRefreshPromise = null;
    }
  });

  inFlightRefreshPromise = refreshTask;
  return refreshTask;
}

/**
 * Send a typed JSON HTTP request to the LANShield FastAPI backend.
 *
 * Automatically refreshes the in-memory access token once via `/api/v1/auth/refresh`
 * when an eligible authenticated request fails with HTTP 401, deduplicating
 * concurrent refresh calls and protecting against stale logout/login races.
 *
 * @param path - API path starting with `/api/...`
 * @param options - Optional standard Fetch RequestInit overrides
 * @returns Parsed JSON payload typed as `T`
 */
export async function apiRequest<T>(path: string, options?: RequestInit): Promise<T> {
  const initialToken = inMemoryAccessToken;
  const initialEpoch = authEpoch;

  let response = await executeFetch(path, options, initialToken);

  if (response.status === 401) {
    const normalizedPath = normalizePathWithoutQuery(path);
    const isExcluded = AUTH_RETRY_EXCLUDED_PATHS.has(normalizedPath);
    const canRetry =
      !isExcluded &&
      initialToken !== null &&
      isReplayableBody(options?.body);

    if (canRetry) {
      // Do not touch or revive sessions if logout or a new login happened while waiting.
      if (authEpoch !== initialEpoch) {
        throw new ApiError(401, await parseErrorMessage(response));
      }

      let nextToken: string;
      if (
        inMemoryAccessToken !== null &&
        inMemoryAccessToken !== initialToken
      ) {
        // Another concurrent request already refreshed the token; reuse it directly.
        nextToken = inMemoryAccessToken;
      } else {
        nextToken = await refreshAccessTokenSingleFlight(initialEpoch);
      }

      if (authEpoch !== initialEpoch) {
        throw new ApiError(401, "Authentication session changed during retry.");
      }

      response = await executeFetch(path, options, nextToken);
      if (response.status === 401 && authEpoch === initialEpoch) {
        // Advance authEpoch via setAccessToken(null) so queued peers immediately
        // recognize the invalidation without issuing another doomed retry or callback.
        setAccessToken(null);
        onSessionExpiredCallback?.();
      }
    }
  }

  if (!response.ok) {
    throw new ApiError(response.status, await parseErrorMessage(response));
  }

  // HTTP 204/205 responses have no body, so skip `.json()` parsing cleanly
  if (response.status === 204 || response.status === 205) {
    return undefined as T;
  }

  return (await response.json()) as T;
}
