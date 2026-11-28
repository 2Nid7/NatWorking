import { apiRequest } from "./client";
import type { LoginPayload, TokenResponse, UserProfile } from "../types/auth";

/**
 * Authenticate administrator credentials and receive an access token + HttpOnly refresh cookie.
 */
export async function login(payload: LoginPayload): Promise<TokenResponse> {
  return apiRequest<TokenResponse>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

/**
 * Attempt to restore a session silently using the HttpOnly refresh cookie.
 */
export async function refreshSession(): Promise<TokenResponse> {
  return apiRequest<TokenResponse>("/api/v1/auth/refresh", {
    method: "POST",
  });
}

/**
 * Clear the HttpOnly refresh cookie on the backend.
 */
export async function logout(): Promise<{ message: string }> {
  return apiRequest<{ message: string }>("/api/v1/auth/logout", {
    method: "POST",
  });
}

/**
 * Fetch the currently authenticated user's profile.
 */
export async function fetchCurrentUser(): Promise<UserProfile> {
  return apiRequest<UserProfile>("/api/v1/auth/me");
}
