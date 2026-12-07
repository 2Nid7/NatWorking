import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, setAccessToken } from "../api/client";
import * as clientModule from "../api/client";
import { fetchDnsQueries } from "../api/dnsApi";
import type { DNSQueryListResponse } from "../types/dns";

describe("dnsApi.fetchDnsQueries", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setAccessToken(null);
  });

  afterEach(() => {
    setAccessToken(null);
  });

  it("calls /api/v1/dns/queries via apiRequest with trimmed filters and serialized scalars", async () => {
    const sampleResponse: DNSQueryListResponse = {
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 25,
      offset: 0,
      cursor: 120,
      earliest_timestamp: null,
    };

    const apiSpy = vi
      .spyOn(clientModule, "apiRequest")
      .mockResolvedValue(sampleResponse);

    const result = await fetchDnsQueries({
      limit: 25,
      offset: 0,
      cursor: 0,
      domain: "  ads.example.com  ",
      status: "  GRAVITY  ",
      client_ip: "  192.168.1.44  ",
      from_ts: " 2026-12-01T10:00:00Z ",
      until_ts: " 2026-12-01T11:00:00Z ",
      include_attribution: false,
    });

    expect(result).toEqual(sampleResponse);
    expect(apiSpy).toHaveBeenCalledTimes(1);

    const calledPath = apiSpy.mock.calls[0][0];
    const [basePath, rawQuery] = calledPath.split("?");
    expect(basePath).toBe("/api/v1/dns/queries");

    const parsed = new URLSearchParams(rawQuery);
    expect(parsed.get("limit")).toBe("25");
    expect(parsed.get("offset")).toBe("0");
    expect(parsed.get("cursor")).toBe("0");
    expect(parsed.get("domain")).toBe("ads.example.com");
    expect(parsed.get("status")).toBe("GRAVITY");
    expect(parsed.get("client_ip")).toBe("192.168.1.44");
    expect(parsed.get("from_ts")).toBe("2026-12-01T10:00:00Z");
    expect(parsed.get("until_ts")).toBe("2026-12-01T11:00:00Z");
    expect(parsed.get("include_attribution")).toBe("false");
  });

  it("omits blank and whitespace-only optional string parameters", async () => {
    const apiSpy = vi.spyOn(clientModule, "apiRequest").mockResolvedValue({
      queries: [],
      total_records: 0,
      filtered_records: 0,
      limit: 50,
      offset: 0,
      cursor: null,
      earliest_timestamp: null,
    });

    await fetchDnsQueries({
      domain: "   ",
      status: "",
      client_ip: "   ",
      from_ts: "",
      until_ts: "  ",
    });

    expect(apiSpy).toHaveBeenCalledWith("/api/v1/dns/queries");
  });

  it("preserves apiRequest auth header, credentials, and ApiError handling", async () => {
    setAccessToken("test-jwt-token");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ detail: "Invalid IPv4/IPv6 address" }), {
        status: 422,
        headers: { "Content-Type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      fetchDnsQueries({
        limit: 50,
        offset: 0,
        client_ip: "not-an-ip",
        include_attribution: false,
      })
    ).rejects.toMatchObject({
      name: "Error",
      status: 422,
      message: "Invalid IPv4/IPv6 address",
    } satisfies Partial<ApiError>);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      "/api/v1/dns/queries?limit=50&offset=0&client_ip=not-an-ip&include_attribution=false"
    );
    expect(init.credentials).toBe("include");
    expect(init.headers).toMatchObject({
      "Content-Type": "application/json",
      Authorization: "Bearer test-jwt-token",
    });
  });
});
