import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiRequest,
  getAccessToken,
  setAccessToken,
  setOnSessionExpired,
} from "../api/client";

describe("client.ts automatic access-token refresh", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setAccessToken(null);
    setOnSessionExpired(null);
  });

  afterEach(() => {
    setAccessToken(null);
    setOnSessionExpired(null);
  });

  it("refreshes once on 401 and replays the original request with the new Bearer token and body", async () => {
    setAccessToken("expired-jwt");
    const fetchMock = vi
      .fn()
      // 1. Original POST request receives 401
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Invalid or expired access token." }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      // 2. Shared /api/v1/auth/refresh succeeds
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "fresh-jwt" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      // 3. Replayed POST request succeeds with original JSON body and new token
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ domain: "ads.example.com", enabled: true }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const payload = JSON.stringify({ domain: "ads.example.com" });
    const result = await apiRequest<{ domain: string; enabled: boolean }>(
      "/api/v1/dns/domains/block",
      {
        method: "POST",
        headers: { Authorization: "Bearer stale-custom-header" },
        body: payload,
      }
    );

    expect(result).toEqual({ domain: "ads.example.com", enabled: true });
    expect(getAccessToken()).toBe("fresh-jwt");
    expect(fetchMock).toHaveBeenCalledTimes(3);

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/auth/refresh",
      expect.objectContaining({
        method: "POST",
        credentials: "include",
      })
    );

    const [retryUrl, retryInit] = fetchMock.mock.calls[2] as [string, RequestInit];
    expect(retryUrl).toBe("/api/v1/dns/domains/block");
    expect(retryInit.method).toBe("POST");
    expect(retryInit.body).toBe(payload);
    expect(retryInit.credentials).toBe("include");
    expect(retryInit.headers).toMatchObject({
      "Content-Type": "application/json",
      Authorization: "Bearer fresh-jwt",
    });
  });

  it("shares one in-flight refresh promise across simultaneous 401 responses", async () => {
    setAccessToken("expired-jwt");
    let resolveRefresh!: (res: Response) => void;

    const fetchMock = vi.fn((url: string, init?: RequestInit) => {
      if (url === "/api/v1/auth/refresh") {
        return new Promise<Response>((resolve) => {
          resolveRefresh = resolve;
        });
      }

      const authHeader = (init?.headers as Record<string, string>)?.Authorization;
      if (authHeader === "Bearer expired-jwt") {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Expired" }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          })
        );
      }

      return Promise.resolve(
        new Response(JSON.stringify({ path: url }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const p1 = apiRequest<{ path: string }>("/api/v1/dns/status");
    const p2 = apiRequest<{ path: string }>("/api/v1/dns/stats");
    const p3 = apiRequest<{ path: string }>("/api/v1/dns/top-domains");

    // Wait until all 3 initial 401s have triggered the single shared refresh call
    await vi.waitFor(() => {
      const refreshCalls = fetchMock.mock.calls.filter(
        ([url]) => url === "/api/v1/auth/refresh"
      );
      expect(refreshCalls).toHaveLength(1);
    });

    resolveRefresh(
      new Response(JSON.stringify({ access_token: "shared-new-jwt" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
    expect(r1.path).toBe("/api/v1/dns/status");
    expect(r2.path).toBe("/api/v1/dns/stats");
    expect(r3.path).toBe("/api/v1/dns/top-domains");

    const refreshCalls = fetchMock.mock.calls.filter(
      ([url]) => url === "/api/v1/auth/refresh"
    );
    expect(refreshCalls).toHaveLength(1);
  });

  it("reuses an already-refreshed token when a late 401 arrives", async () => {
    setAccessToken("old-jwt");
    let firstCall = true;
    let releaseLateRequest!: (res: Response) => void;

    const fetchMock = vi.fn((url: string, init?: RequestInit) => {
      if (url === "/api/v1/auth/refresh") {
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: "refreshed-jwt" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }

      const authHeader = (init?.headers as Record<string, string>)?.Authorization;
      if (url === "/api/v1/dns/queries" && authHeader === "Bearer old-jwt") {
        // Simulates a slower in-flight request that finishes with 401 *after* another
        // request already updated `inMemoryAccessToken` to "refreshed-jwt".
        return new Promise<Response>((resolve) => {
          releaseLateRequest = resolve;
        });
      }

      if (firstCall && authHeader === "Bearer old-jwt") {
        firstCall = false;
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Expired" }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          })
        );
      }

      return Promise.resolve(
        new Response(JSON.stringify({ ok: true, url }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const latePromise = apiRequest<{ ok: boolean }>("/api/v1/dns/queries");
    const fastResult = await apiRequest<{ ok: boolean }>("/api/v1/dns/status");
    expect(fastResult.ok).toBe(true);
    expect(getAccessToken()).toBe("refreshed-jwt");

    // Now release the late 401 response for `old-jwt`
    releaseLateRequest(
      new Response(JSON.stringify({ detail: "Expired" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );
    const lateResult = await latePromise;
    expect(lateResult.ok).toBe(true);

    // Total refresh calls must remain 1 because the late 401 reused `refreshed-jwt`
    const refreshCalls = fetchMock.mock.calls.filter(
      ([url]) => url === "/api/v1/auth/refresh"
    );
    expect(refreshCalls).toHaveLength(1);
  });

  it("retries at most once when the retried request also returns 401", async () => {
    setAccessToken("expired-jwt");
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "fresh-but-rejected" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "User disabled" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiRequest("/api/v1/dns/status")).rejects.toMatchObject({
      status: 401,
      message: "User disabled",
    } satisfies Partial<ApiError>);

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(getAccessToken()).toBeNull();
    expect(onExpired).toHaveBeenCalledTimes(1);
  });

  it("never refreshes or retries for login, refresh, or logout endpoints", async () => {
    setAccessToken("some-token");

    for (const authPath of [
      "/api/v1/auth/login",
      "/api/v1/auth/refresh",
      "/api/v1/auth/logout",
      "/api/v1/auth/login?next=%2F",
    ]) {
      const fetchMock = vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
      vi.stubGlobal("fetch", fetchMock);

      await expect(
        apiRequest(authPath, { method: "POST" })
      ).rejects.toMatchObject({ status: 401 });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    }
  });

  it("does not attempt refresh when no access token was present on the failed request", async () => {
    setAccessToken(null);
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);

    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Authentication required." }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiRequest("/api/v1/dns/status")).rejects.toMatchObject({
      status: 401,
      message: "Authentication required.",
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onExpired).not.toHaveBeenCalled();
  });

  it("clears in-memory token and fires onSessionExpired when refresh fails", async () => {
    setAccessToken("expired-jwt");
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Invalid or expired refresh session." }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiRequest("/api/v1/dns/status")).rejects.toMatchObject({
      status: 401,
      message: "Invalid or expired refresh session.",
    });

    expect(getAccessToken()).toBeNull();
    expect(onExpired).toHaveBeenCalledTimes(1);
  });

  it("prevents stale refresh from restoring a logged-out session", async () => {
    setAccessToken("expired-jwt");
    let resolveRefresh!: (res: Response) => void;

    const fetchMock = vi.fn((url: string) => {
      if (url === "/api/v1/auth/refresh") {
        return new Promise<Response>((resolve) => {
          resolveRefresh = resolve;
        });
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const reqPromise = apiRequest("/api/v1/dns/status");
    await vi.waitFor(() => expect(resolveRefresh).toBeDefined());

    // Simulate explicit logout while refresh is still in flight
    setAccessToken(null);

    resolveRefresh(
      new Response(JSON.stringify({ access_token: "zombie-token" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    await expect(reqPromise).rejects.toMatchObject({ status: 401 });
    expect(getAccessToken()).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not overwrite a newer login token or fire session-expired if an older refresh resolves or fails", async () => {
    setAccessToken("user1-expired-jwt");
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);
    let resolveOldRefresh!: (res: Response) => void;

    const fetchMock = vi.fn((url: string) => {
      if (url === "/api/v1/auth/refresh") {
        return new Promise<Response>((resolve) => {
          resolveOldRefresh = resolve;
        });
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const staleReq = apiRequest("/api/v1/dns/status");
    await vi.waitFor(() => expect(resolveOldRefresh).toBeDefined());

    // Newer login completes while old refresh is still pending
    setAccessToken("user2-new-login-jwt");

    resolveOldRefresh(
      new Response(JSON.stringify({ detail: "Old session expired" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );

    await expect(staleReq).rejects.toMatchObject({ status: 401 });
    expect(getAccessToken()).toBe("user2-new-login-jwt");
    expect(onExpired).not.toHaveBeenCalled();
  });

  it("skips automatic retry for non-replayable ReadableStream request bodies", async () => {
    if (typeof ReadableStream === "undefined") {
      return;
    }

    setAccessToken("expired-jwt");
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Expired" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    const streamBody = new ReadableStream();
    await expect(
      apiRequest("/api/v1/dns/domains/block", {
        method: "POST",
        body: streamBody,
      })
    ).rejects.toMatchObject({ status: 401 });

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("strips caller Authorization header case-insensitively and preserves custom headers across retry", async () => {
    setAccessToken("expired-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "fresh-jwt" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const callerHeaders = new Headers({
      Authorization: "Bearer caller-stale-token",
      "X-Custom": "keep-me",
    });

    const result = await apiRequest<{ ok: boolean }>("/api/v1/dns/status", {
      headers: callerHeaders,
    });
    expect(result).toEqual({ ok: true });

    const retryInit = fetchMock.mock.calls[2][1] as RequestInit;
    const retryHeaderEntries = Object.entries(
      retryInit.headers as Record<string, string>
    );
    const authEntries = retryHeaderEntries.filter(
      ([k]) => k.toLowerCase() === "authorization"
    );

    expect(authEntries).toHaveLength(1);
    expect(authEntries[0][1]).toBe("Bearer fresh-jwt");
    expect((retryInit.headers as Record<string, string>)["x-custom"]).toBe("keep-me");
  });

  it("invalidates session once when concurrent requests share a refresh and both retries fail with 401", async () => {
    setAccessToken("expired-jwt");
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);

    const fetchMock = vi.fn((url: string, init?: RequestInit) => {
      if (url === "/api/v1/auth/refresh") {
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: "still-bad-jwt" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      const authHeader = (init?.headers as Record<string, string>)?.Authorization;
      return Promise.resolve(
        new Response(
          JSON.stringify({ detail: `Rejected ${authHeader ?? "none"}` }),
          {
            status: 401,
            headers: { "Content-Type": "application/json" },
          }
        )
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const [resA, resB] = await Promise.allSettled([
      apiRequest("/api/v1/dns/status"),
      apiRequest("/api/v1/dns/stats"),
    ]);

    expect(resA.status).toBe("rejected");
    expect(resB.status).toBe("rejected");
    expect(getAccessToken()).toBeNull();
    expect(onExpired).toHaveBeenCalledTimes(1);

    const refreshCalls = fetchMock.mock.calls.filter(
      ([u]) => u === "/api/v1/auth/refresh"
    );
    expect(refreshCalls).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(5);
  });

  it("does not clear a newer login token when a delayed retry from an older session returns 401", async () => {
    setAccessToken("user1-expired-jwt");
    const onExpired = vi.fn();
    setOnSessionExpired(onExpired);

    let resolveRetry!: (res: Response) => void;
    const fetchMock = vi.fn((url: string, init?: RequestInit) => {
      if (url === "/api/v1/auth/refresh") {
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: "user1-refreshed-jwt" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      const authHeader = (init?.headers as Record<string, string>)?.Authorization;
      if (authHeader === "Bearer user1-refreshed-jwt") {
        return new Promise<Response>((resolve) => {
          resolveRetry = resolve;
        });
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const staleReq = apiRequest("/api/v1/dns/status");
    await vi.waitFor(() => expect(resolveRetry).toBeDefined());

    // Simulate newer user login completing before the delayed retry settles
    setAccessToken("user2-new-login-jwt");

    resolveRetry(
      new Response(JSON.stringify({ detail: "Old session still rejected" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );

    await expect(staleReq).rejects.toMatchObject({ status: 401 });
    expect(getAccessToken()).toBe("user2-new-login-jwt");
    expect(onExpired).not.toHaveBeenCalled();
  });

  it("does not inject application/json Content-Type when request body is FormData", async () => {
    setAccessToken("active-jwt");
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "fresh-jwt" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ uploaded: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const formData = new FormData();
    formData.append("file", "sample-content");

    const res = await apiRequest<{ uploaded: boolean }>("/api/v1/upload", {
      method: "POST",
      body: formData,
    });
    expect(res).toEqual({ uploaded: true });

    const initialHeaders = (fetchMock.mock.calls[0][1] as RequestInit)
      .headers as Record<string, string>;
    const retryHeaders = (fetchMock.mock.calls[2][1] as RequestInit)
      .headers as Record<string, string>;

    expect(
      Object.keys(initialHeaders).some((k) => k.toLowerCase() === "content-type")
    ).toBe(false);
    expect(
      Object.keys(retryHeaders).some((k) => k.toLowerCase() === "content-type")
    ).toBe(false);
  });
});
