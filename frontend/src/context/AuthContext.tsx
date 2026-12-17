import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import * as authApi from "../api/authApi";
import { setAccessToken, setOnSessionExpired } from "../api/client";
import type { LoginPayload, UserProfile } from "../types/auth";

interface AuthContextValue {
  user: UserProfile | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (payload: LoginPayload) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

/**
 * Global authentication provider managing in-memory access tokens and
 * automatic session restoration via the backend's HttpOnly refresh cookie.
 */
export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  useEffect(() => {
    let isMounted = true;

    // Clear React auth state if automatic token refresh fails mid-session.
    setOnSessionExpired(() => {
      if (isMounted) {
        setUser((prev) => (prev === null ? prev : null));
      }
    });

    async function restoreSession() {
      try {
        const tokenData = await authApi.refreshSession();
        if (isMounted) {
          setAccessToken(tokenData.access_token);
          setUser(tokenData.user);
        }
      } catch {
        // No active refresh cookie; user remains unauthenticated
        if (isMounted) {
          setAccessToken(null);
          setUser(null);
        }
      } finally {
        if (isMounted) {
          setIsLoading(false);
        }
      }
    }

    restoreSession();

    return () => {
      isMounted = false;
      setOnSessionExpired(null);
    };
  }, []);

  const login = useCallback(async (payload: LoginPayload) => {
    const tokenData = await authApi.login(payload);
    setAccessToken(tokenData.access_token);
    setUser(tokenData.user);
  }, []);

  const logout = useCallback(async () => {
    // Clear in-memory auth state and advance authEpoch immediately so any
    // in-flight token refresh finishes as stale and cannot restore the session.
    setAccessToken(null);
    setUser(null);
    try {
      await authApi.logout();
    } finally {
      setAccessToken(null);
      setUser(null);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated: user !== null,
        isLoading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

/**
 * Hook for accessing authentication state and login/logout actions.
 */
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider.");
  }
  return ctx;
}
